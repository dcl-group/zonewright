//! Tests of the DNSimple client (`dnsimple`) against its mock.
#![cfg(feature = "dnsimple")]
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
use zonewright::providers::dnsimple::{Dnsimple, DnsimpleConfig, DnsimpleCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet, RrsetTtl, SetOutcome,
    SkipReason, SoaFields, TargetName, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::axum;
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::dnsimple::{DnsimpleMock, Extra, Paging, Seed};
use zonewright_mock::echo::{EchoServer, Echoed, Render};

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The account token of the standard seed.
const TOKEN: &str = "test-only-token";

/// The account of the standard seed.
const ACCOUNT: u64 = 1010;

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const WHOAMI: &str = "/v2/whoami";
const ZONES: &str = "/v2/*/zones";
const ZONE: &str = "/v2/*/zones/*";
const RECORDS: &str = "/v2/*/zones/*/records";
const RECORD: &str = "/v2/*/zones/*/records/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`, the account read from the token.
fn settings(base_url: String) -> DnsimpleConfig {
    let mut config = DnsimpleConfig::default();
    config.base_url = base_url;
    config
}

fn credentials(token: &str) -> DnsimpleCredentials {
    DnsimpleCredentials::new(SecretString::from(token.to_owned()))
}

fn client_with(mock: &DnsimpleMock, token: &str, ctx: &Context) -> Dnsimple {
    Dnsimple::new(settings(mock.base_url()), credentials(token), ctx).unwrap()
}

/// A client with `account_id` in its settings.
fn client_for_account(mock: &DnsimpleMock, token: &str, account: u64) -> Dnsimple {
    let mut config = settings(mock.base_url());
    config.account_id = Some(account);
    Dnsimple::new(config, credentials(token), &context()).unwrap()
}

async fn setup() -> (DnsimpleMock, Dnsimple) {
    let mock = DnsimpleMock::start(Seed::standard()).await;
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
fn writes(mock: &DnsimpleMock) -> usize {
    let log = mock.log();
    log.count(Some("POST"), RECORDS)
        + log.count(Some("PATCH"), RECORD)
        + log.count(Some("DELETE"), RECORD)
}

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

/// The contents of the records of `rtype` at `owner`, sorted.
fn stored(mock: &DnsimpleMock, owner: &str, rtype: &str) -> Vec<String> {
    let mut values: Vec<String> = mock
        .control()
        .records_at(owner, rtype)
        .into_iter()
        .map(|r| r.content)
        .collect();
    values.sort();
    values
}

/// A listing answer in the documented shape.
fn listing_body(records: &serde_json::Value, total: usize, page: usize, pages: usize) -> String {
    serde_json::json!({
        "data": records,
        "pagination": {
            "current_page": page, "per_page": 100, "total_entries": total, "total_pages": pages
        }
    })
    .to_string()
}

/// One record in the documented shape.
fn record_json(id: u64, rtype: &str, name: &str, content: &str) -> serde_json::Value {
    serde_json::json!({
        "id": id, "zone_id": "example.org", "parent_id": null, "name": name,
        "content": content, "ttl": 120, "priority": null, "type": rtype,
        "regions": ["global"], "system_record": false,
        "created_at": "2016-01-07T17:45:13Z", "updated_at": "2016-01-07T17:45:13Z"
    })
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

assert_not_impl!(Dnsimple: std::fmt::Display, serde::Serialize);
assert_not_impl!(DnsimpleCredentials: std::fmt::Display, serde::Serialize);

/// What the echo's listings answer.
#[derive(Clone, Copy, Debug)]
enum Existing {
    Nothing,
    Foreign,
    Ours,
    /// A CNAME at the name, for the in-place update of the record level.
    Cname,
}

/// A renderer that answers the zone and the record listings like the API and every other
/// request with `errors`.
fn zone_then(errors: Render, existing: Existing) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        if !e.path.ends_with("/records") {
            let body =
                serde_json::json!({"data": {"id": 1, "name": "example.org", "active": true}});
            return (StatusCode::OK, axum::Json(body)).into_response();
        }
        let records = match existing {
            Existing::Nothing => serde_json::json!([]),
            Existing::Foreign => {
                serde_json::json!([record_json(1001, "TXT", "_acme-challenge", "foreign")])
            }
            Existing::Ours => {
                serde_json::json!([record_json(1001, "TXT", "_acme-challenge", "v1")])
            }
            Existing::Cname => serde_json::json!([record_json(
                1001,
                "CNAME",
                "_acme-challenge",
                "old.example.net"
            )]),
        };
        let count = records.as_array().map_or(0, Vec::len);
        let body = listing_body(&records, count, 1, 1);
        (StatusCode::OK, [("content-type", "application/json")], body).into_response()
    })
}

/// A renderer that answers `whoami` like the API (an account token) and every other request
/// with `errors`.
fn whoami_then(errors: Render) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method == Method::GET && e.path.ends_with("/whoami") {
            let body = serde_json::json!({"data": {"user": null, "account": {"id": ACCOUNT}}});
            return (StatusCode::OK, axum::Json(body)).into_response();
        }
        errors(e)
    })
}

/// A client of the echo with `account_id` set, so that no request but `check` needs `whoami`.
fn echo_client(echo: &EchoServer, ctx: &Context) -> Dnsimple {
    let mut config = settings(echo.url("/v2"));
    config.account_id = Some(ACCOUNT);
    Dnsimple::new(config, credentials(CANARY_TOKEN), ctx).unwrap()
}

#[derive(Clone, Copy, Debug)]
enum Write {
    Add,
    Remove,
}

/// `check` and a write against an echo that quotes every request back: no canary in any error,
/// `ZoneCheck::detail` or `Debug`, and the write's error shows the redaction.
async fn echo_round(label: &str, client: &Dnsimple, write: Write) {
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
        assert_clean(label, text, &[CANARY_TOKEN]);
    }
}

/// `check` and the TXT writes against an echo, for every dialect. Four kinds of request reach
/// it: the identity read, the zone read, the create and the delete; each is sent the number of
/// times the retry rule allows.
#[tokio::test]
async fn dnsimple_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        // The identity read is the echo.
        for status in [400, 401] {
            let label = format!("{} {:?} {status} whoami", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, Write::Add).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
        }
        // The identity read is answered; the zone read is the echo.
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} zone", dialect.name, dialect.spelling);
            echo.reset(
                dialect
                    .echo(status)
                    .render_under(WHOAMI, whoami_then(dialect.render.clone())),
            );
            let client = echo_client(&echo, &ctx);
            let e = client.check(&[zone()]).await.unwrap_err();
            let text = format!("{e} | {e:?} | {client:?}");
            assert_clean(&label, &text, &[CANARY_TOKEN]);
            assert_eq!(
                echo.log().count(Some("GET"), ZONE),
                1,
                "{label}: the zone read did not reach the echo once"
            );
        }
        // The identity and the listings answer normally, so the write itself reaches the echo:
        // a create (with and without a foreign record at the name) and a delete. A 500 to an
        // idempotent read would be retried with real back-off sleeps, without coverage: the
        // reads are answered.
        for (existing, write, statuses) in [
            (
                Existing::Nothing,
                Write::Add,
                [400, 401, 402, 403, 412, 500].as_slice(),
            ),
            (
                Existing::Foreign,
                Write::Add,
                [400, 401, 403, 500].as_slice(),
            ),
            (Existing::Ours, Write::Remove, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {write:?}", dialect.name, dialect.spelling);
                echo.reset(
                    dialect
                        .echo(status)
                        .render_under(WHOAMI, whoami_then(dialect.render.clone()))
                        .render_under(
                            "/v2/1010/zones",
                            zone_then(dialect.render.clone(), existing),
                        ),
                );
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, write).await;
                let (method, path) = match write {
                    Write::Add => ("POST", RECORDS),
                    Write::Remove => ("DELETE", RECORD),
                };
                // A create is sent once; a delete is idempotent but none of these statuses is
                // retried.
                assert_eq!(
                    echo.log().count(Some(method), path),
                    1,
                    "{label}: the write did not reach the echo exactly once"
                );
            }
        }
    }
}

/// What the echo answers for each record-level request kind.
#[derive(Clone, Copy, Debug)]
enum RecordWrite {
    /// A create: no record at the name.
    Create,
    /// An update in place: a CNAME at the name.
    Update,
    /// A delete: a TXT record at the name.
    Delete,
    /// The zone listing itself is the echo.
    List,
}

/// The record-level requests against an echo, for every dialect: the create, the update, the
/// delete and the zone listing. No canary in any error or `Debug`, the error shows the
/// redaction, and each request reached the echo the expected number of times.
#[tokio::test]
async fn dnsimple_secret_echo_record_level() {
    let ctx = context();
    let echo = EchoServer::start(200).await;
    for dialect in dialects() {
        for (kind, statuses) in [
            (RecordWrite::Create, [400, 401, 403, 412, 500].as_slice()),
            (RecordWrite::Update, [400, 401, 403, 500].as_slice()),
            (RecordWrite::Delete, [400, 401, 403].as_slice()),
            (RecordWrite::List, [400, 401, 403].as_slice()),
        ] {
            for &status in statuses {
                let label = format!("{} {:?} {status} {kind:?}", dialect.name, dialect.spelling);
                let existing = match kind {
                    RecordWrite::Create | RecordWrite::List => Existing::Nothing,
                    RecordWrite::Update => Existing::Cname,
                    RecordWrite::Delete => Existing::Ours,
                };
                let mut config = dialect.echo(status);
                if !matches!(kind, RecordWrite::List) {
                    config = config.render_under(
                        "/v2/1010/zones",
                        zone_then(dialect.render.clone(), existing),
                    );
                }
                echo.reset(config);
                let client = echo_client(&echo, &ctx);
                let result = match kind {
                    RecordWrite::Create => {
                        let set = rr(NAME, RecordType::A, None, &["192.0.2.1"]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordWrite::Update => {
                        let set = rr(NAME, RecordType::CNAME, None, &["new.example.net."]);
                        client
                            .set_rrset(&zone(), &set, Expect::Any)
                            .await
                            .map(|o| format!("{o:?}"))
                    }
                    RecordWrite::Delete => client
                        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
                        .await
                        .map(|o| format!("{o:?}")),
                    RecordWrite::List => client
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
                assert_clean(&label, &text, &[CANARY_TOKEN]);
                let (method, path) = match kind {
                    RecordWrite::Create => ("POST", RECORDS),
                    RecordWrite::Update => ("PATCH", RECORD),
                    RecordWrite::Delete => ("DELETE", RECORD),
                    RecordWrite::List => ("GET", RECORDS),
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

/// A `TRACE` capture over a success, repeated 401s, a 500 and a wrong token: the transport's
/// events are there, and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn dnsimple_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.token = CANARY_TOKEN.into();
    let mock = DnsimpleMock::start(seed).await;
    let client = client_with(&mock, CANARY_TOKEN, &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();
    remove(&client, "v1").await.unwrap();
    client
        .set_rrset(
            &zone(),
            &rr("www.example.org", RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap();

    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(401));
    let e = add(&client, "v3").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", RECORDS).status(500));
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
        assert_clean(
            "dnsimple logs and errors",
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn dnsimple_name_outside_zone_sends_nothing() {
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
            [rdata(RecordType::A, "192.0.2.1")],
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
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A value the capabilities do not accept and a TTL outside the range are refused before any
/// request.
#[tokio::test]
async fn dnsimple_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    for value in ["two words", "quo\"te", "back\\slash"] {
        let e = add(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
        let e = remove(&client, value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{value}: {e:?}");
    }
    for ttl in [10, 59, 259_201] {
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
    let e = client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("v1"),
            Some(RrsetTtl::ProviderDefault),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// `Created`, `Appended` for a second value (the apex and the wildcard of one certificate share
/// a name), then `AlreadyPresent` without a write.
#[tokio::test]
async fn dnsimple_add_is_idempotent() {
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
/// leaves the foreign records and their TTLs as they were. A single foreign value is never a
/// reason to delete anything.
#[tokio::test]
async fn dnsimple_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "foreign-1", 600);
    control.insert_record("example.org", NAME, "TXT", "foreign-2", 900);
    let original = control.records();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["foreign-1", "foreign-2", "ours"]);
    // The value joined the set with the set's TTL as read (the smallest).
    assert_eq!(control.records_at(NAME, "TXT")[2].ttl, 600);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.records(), original);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_record("example.org", other, "TXT", "foreign", 60);
    let before = writes(&mock);
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("ours"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), before);
    assert_eq!(control.txt_values(other), ["foreign"]);
}

/// Records of other types at the same name and TXT records at other names are not touched and
/// are not mistaken for ours, also when an answer holds them (the type filter is checked on the
/// client's side).
#[tokio::test]
async fn dnsimple_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "A", "192.0.2.1", 300);
    control.insert_record("example.org", "other.example.org", "TXT", "AAA", 300);
    let original = control.records();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(control.records(), original);

    // An answer with an A record of the value at the name: not ours.
    let body = listing_body(
        &serde_json::json!([record_json(1, "A", "_acme-challenge", "AAA")]),
        1,
        1,
        1,
    );
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, body));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

#[tokio::test]
async fn dnsimple_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records().is_empty());
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
}

#[tokio::test]
async fn dnsimple_remove_is_idempotent() {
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
    assert!(mock.control().records().is_empty());
}

/// Every record with the value is removed (a duplicate made by a writer outside the process),
/// and nothing else.
#[tokio::test]
async fn dnsimple_remove_deletes_every_copy_of_the_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_record("example.org", NAME, "TXT", "AAA", 120);
    control.insert_record("example.org", NAME, "TXT", "foreign", 120);
    control.insert_record("example.org", NAME, "TXT", "AAA", 120);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["foreign"]);
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// Two clients sharing a `Context` add to one name at once, the first write delayed: the second
/// waits for the lock and sees the first one's record. Without the name lock both would read "no
/// record" and both report `Created`.
#[tokio::test]
async fn dnsimple_concurrent_adds_are_serialized() {
    let mock = DnsimpleMock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, TOKEN, &ctx);
    let b = client_with(&mock, TOKEN, &ctx);
    mock.faults()
        .push(Fault::on("POST", RECORDS).delay(Duration::from_millis(300)));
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

/// A foreign value added between the read and the write is not lost: the create names only our
/// value.
#[tokio::test]
async fn dnsimple_foreign_value_added_between_read_and_write_survives() {
    let (mock, client) = setup().await;
    let hook = mock.control().clone();
    mock.faults().push(Fault::on("POST", RECORDS).run(move || {
        hook.insert_record("example.org", NAME, "TXT", "foreign", 600);
    }));
    add(&client, "ours").await.unwrap();
    let mut values = mock.control().txt_values(NAME);
    values.sort();
    assert_eq!(values, ["foreign", "ours"]);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME), ["foreign"]);
    assert_eq!(mock.control().records()[0].ttl, 600);
}

/// The zone is deleted and created again between the read and the delete: the delete is
/// answered 404, and the removal never reports success for a value that is still published. A
/// record that is gone for another reason is a success.
#[tokio::test]
async fn dnsimple_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "AAA").await.unwrap();
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_record(id);
    }));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.records().is_empty());

    add(&client, "AAA").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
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
    assert!(control.records().is_empty());
}

/// Retry behavior: a create is sent once whatever happens (a 502, a 429, a 401 and a 400 are the
/// operation's error, and the repeat starts with a read); a repeated create could add a second
/// copy of the value.
#[tokio::test]
async fn dnsimple_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let posts = || mock.log().count(Some("POST"), RECORDS);

    for (fault, kind) in [
        (Fault::on("POST", RECORDS).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", RECORDS).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", RECORDS).status(401), ErrorKind::Auth),
        (Fault::on("POST", RECORDS).status(403), ErrorKind::Forbidden),
        (
            Fault::on("POST", RECORDS).respond(
                400,
                r#"{"message":"Validation failed","errors":{"content":["is invalid"]}}"#,
            ),
            ErrorKind::Rejected,
        ),
    ] {
        let before = posts();
        mock.faults().push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(posts(), before + 1, "{e:?}");
        assert!(mock.control().records().is_empty());
    }

    // The create is answered 502 but was applied: the repeat finds the value instead of
    // adding a second copy.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || {
                hook.insert_record("example.org", NAME, "TXT", "AAA", 120);
            })
            .status(502),
    );
    let before = posts();
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(posts(), before + 1);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(posts(), before + 1);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// The delete of one record by its identifier is the one write that is repeated: a 502 is
/// retried, and a retry that finds the record gone is a success. A rate limit with a long wait,
/// a rejected token and a refusal are not repeated.
#[tokio::test]
async fn dnsimple_delete_by_id_is_retried() {
    let (mock, client) = setup().await;
    let deletes = || mock.log().count(Some("DELETE"), RECORD);
    add(&client, "AAA").await.unwrap();
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(deletes(), 2);

    add(&client, "AAA").await.unwrap();
    for (fault, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("DELETE", RECORD).status(401), ErrorKind::Auth),
        (Fault::on("DELETE", RECORD).status(400), ErrorKind::Rejected),
    ] {
        let before = deletes();
        mock.faults().push(fault);
        let e = remove(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(deletes(), before + 1, "{e:?}");
        assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    }
}

// ---- The account -------------------------------------------------------------------------------

/// With an account token and no `account_id`, the account is read once with `whoami` and used
/// in every path; `check` reads the identity on every call.
#[tokio::test]
async fn dnsimple_account_is_read_once_from_the_token() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    add(&client, "BBB").await.unwrap();
    client.list_rrsets(&zone()).await.unwrap();
    client.list_zones().await.unwrap();
    remove(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 1);
    for request in mock.log().entries() {
        assert!(
            request.path == WHOAMI || request.path.starts_with("/v2/1010/zones"),
            "{}",
            request.path
        );
    }
    client.check(&[zone()]).await.unwrap();
    client.check(&[zone()]).await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 3);

    // A failed `whoami` is not remembered: the next call reads it again.
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", WHOAMI).status(401));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 2);
}

/// A user token reaches every account of its user, and `whoami` names none: without
/// `account_id` every operation is `Error::Config` after the identity read and before any other
/// request; with it, the client works and reads the identity only in `check`.
#[tokio::test]
async fn dnsimple_user_token_needs_account_id() {
    let mut seed = Seed::standard();
    seed.user_tokens = vec!["test-only-user-token".into()];
    let mock = DnsimpleMock::start(seed).await;
    let client = client_with(&mock, "test-only-user-token", &context());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert!(e.to_string().contains("account_id"), "{e}");
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(mock.log().len(), mock.log().count(Some("GET"), WHOAMI));

    mock.log().clear();
    let client = client_for_account(&mock, "test-only-user-token", ACCOUNT);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 0);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(report.zones[0].found);
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 1);
}

/// `account_id` that is not the account of an account token is `Error::Config` in `check`; an
/// operation under another account is answered 404, the zone not visible.
#[tokio::test]
async fn dnsimple_configured_account_must_be_the_tokens() {
    let mock = DnsimpleMock::start(Seed::standard()).await;
    let client = client_for_account(&mock, TOKEN, 999);
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), ZONE), 0);
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert!(mock.control().records().is_empty());

    let client = client_for_account(&mock, TOKEN, ACCOUNT);
    client.check(&[zone()]).await.unwrap();
}

// ---- Requests and answers ----------------------------------------------------------------------

/// The requests as the sources describe them: the identity, the listing filtered by type with
/// the documented maximum page size, the create with the relative name, `""` for the apex.
#[tokio::test]
async fn dnsimple_request_shapes() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    let log = mock.log();
    let get = log.matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(get.path, "/v2/1010/zones/example.org/records");
    assert_eq!(get.query.as_deref(), Some("type=TXT&per_page=100&page=1"));
    assert_eq!(
        get.headers.get("authorization").unwrap(),
        &format!("Bearer {TOKEN}")
    );
    let post = log.matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(
        post.body_json().unwrap(),
        serde_json::json!({"name": "_acme-challenge", "type": "TXT", "content": "v1", "ttl": 120})
    );
    assert_eq!(post.header("content-type"), Some("application/json"));
    client
        .add_txt_value(&zone(), &zone(), &txt("apex"), None)
        .await
        .unwrap();
    let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
    assert_eq!(post.body_json().unwrap()["name"], "");
    assert_eq!(mock.control().txt_values("example.org"), ["apex"]);
    let delete_path = {
        remove(&client, "v1").await.unwrap();
        mock.log()
            .matching(Some("DELETE"), RECORD)
            .pop()
            .unwrap()
            .path
    };
    assert!(delete_path.starts_with("/v2/1010/zones/example.org/records/"));
}

/// An answer may state TXT content wrapped in quotes (the form the provider publishes): the
/// values read the same, and a repeat neither writes nor removes the wrong record.
#[tokio::test]
async fn dnsimple_quoted_txt_answers_read_the_same() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.set_txt_quoted(true);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    control.insert_record("example.org", NAME, "TXT", "\"foreign\"", 120);
    assert_eq!(
        client
            .get_rrset(&zone(), &name(), RecordType::TXT)
            .await
            .unwrap(),
        Some(rr(
            NAME,
            RecordType::TXT,
            Some(120),
            &["\"AAA\"", "\"foreign\""]
        ))
    );
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(control.txt_values(NAME), ["\"foreign\""]);
}

/// The TTL a value is written with: the configured one for a new set, the caller's when given,
/// the set's own when the name has TXT records.
#[tokio::test]
async fn dnsimple_ttl_policy() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().records()[0].ttl, 120);
    client
        .add_txt_value(
            &zone(),
            &dn("_acme-challenge.www.example.org"),
            &txt("v"),
            Some(RrsetTtl::from_secs(300).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .records_at("_acme-challenge.www.example.org", "TXT")[0]
            .ttl,
        300
    );
    let mut config = settings(mock.base_url());
    config.ttl = RrsetTtl::from_secs(3600).unwrap();
    let configured = Dnsimple::new(config, credentials(TOKEN), &context()).unwrap();
    configured
        .add_txt_value(&zone(), &dn("_x.example.org"), &txt("v"), None)
        .await
        .unwrap();
    assert_eq!(
        mock.control().records_at("_x.example.org", "TXT")[0].ttl,
        3600
    );
    // Joining a set takes the set's TTL.
    configured
        .add_txt_value(&zone(), &name(), &txt("BBB"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().records_at(NAME, "TXT")[1].ttl, 120);
}

/// A listing reads every page by number, with the documented page size; a listing that is
/// short of its total, that repeats a page, answers another page or states too few pages is
/// `Error::Protocol`, and nothing is written after it.
#[tokio::test]
async fn dnsimple_listing_pages_by_number() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..5 {
        control.insert_record("example.org", NAME, "TXT", &format!("v{i}"), 120);
    }
    control.set_page_cap(2);
    assert_eq!(
        add(&client, "v4").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    let gets = mock.log().matching(Some("GET"), RECORDS);
    let queries: Vec<String> = gets.iter().map(|r| r.query.clone().unwrap()).collect();
    assert_eq!(
        queries,
        [
            "type=TXT&per_page=100&page=1",
            "type=TXT&per_page=100&page=2",
            "type=TXT&per_page=100&page=3"
        ]
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(listing.rrsets[0].records().len(), 5);

    for paging in [Paging::IgnorePage, Paging::OnePage] {
        control.set_paging(paging);
        let before = writes(&mock);
        let e = add(&client, "new").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{paging:?}: {e:?}");
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{paging:?}: {e:?}");
        assert_eq!(writes(&mock), before, "{paging:?}");
    }
    control.set_paging(Paging::Standard);

    // Answers built by hand: short of the total, another page than asked, an empty page before
    // the end, and a total that changes between pages.
    let one = serde_json::json!([record_json(1, "TXT", "_acme-challenge", "x")]);
    let other = serde_json::json!([record_json(2, "TXT", "_acme-challenge", "y")]);
    for bodies in [
        vec![listing_body(&one, 2, 1, 1)],
        vec![listing_body(&one, 1, 2, 1)],
        vec![
            listing_body(&one, 3, 1, 3),
            listing_body(&serde_json::json!([]), 3, 2, 3),
        ],
        vec![listing_body(&one, 2, 1, 2), listing_body(&one, 2, 2, 2)],
    ] {
        mock.faults().clear();
        for body in &bodies {
            mock.faults()
                .push(Fault::on("GET", RECORDS).respond(200, body.clone()));
        }
        let before = writes(&mock);
        let e = add(&client, "new").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{bodies:?}: {e:?}");
        assert_eq!(writes(&mock), before);
    }
    // A total that changes between pages: the zone changed while it was read, and a repeat
    // reads it again.
    mock.faults().clear();
    for body in [listing_body(&one, 2, 1, 2), listing_body(&other, 3, 2, 2)] {
        mock.faults()
            .push(Fault::on("GET", RECORDS).respond(200, body));
    }
    let before = writes(&mock);
    let e = add(&client, "new").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(writes(&mock), before);
    mock.faults().clear();
    // An empty listing may state no page at all.
    let empty = listing_body(&serde_json::json!([]), 0, 1, 0);
    mock.faults()
        .push(Fault::on("GET", RECORDS).respond(200, empty));
    assert_eq!(
        client
            .get_rrset(&zone(), &dn("none.example.org"), RecordType::A)
            .await
            .unwrap(),
        None
    );
}

/// `list_zones` reads every page of the account's zones.
#[tokio::test]
async fn dnsimple_list_zones_pages_by_number() {
    let (mock, client) = setup().await;
    for zone in ["b.example", "a.example", "c.example"] {
        mock.control().insert_zone(zone);
    }
    mock.control().set_page_cap(2);
    let zones: Vec<String> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name.to_string())
        .collect();
    assert_eq!(
        zones,
        ["a.example.", "b.example.", "c.example.", "example.org."]
    );
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
}

/// A zone listing that holds a zone object without a name is `Protocol`, not a shorter list.
#[tokio::test]
async fn dnsimple_zone_listing_without_a_name_is_a_protocol_error() {
    let (mock, client) = setup().await;
    let zones = serde_json::json!([
        {"id": 2, "account_id": 1010, "name": "example.org", "active": true, "secondary": false},
        {"id": 1, "account_id": 1010}
    ]);
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, listing_body(&zones, 2, 1, 1)));
    let e = client.list_zones().await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), ZONES), 1);
}

/// `check` proves the token with `whoami`, reports a missing zone as not found, and warns about
/// a zone whose DNS services are off or that is a secondary zone; a wrong token is `Auth`.
#[tokio::test]
async fn dnsimple_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    mock.control().insert_zone("off.example");
    mock.control().set_zone_flags("off.example", false, false);
    mock.control().insert_zone("second.example");
    mock.control().set_zone_flags("second.example", true, true);
    let zones = [
        zone(),
        dn("missing.example"),
        dn("off.example"),
        dn("second.example"),
    ];
    let report = client.check(&zones).await.unwrap();
    assert!(report.credentials_verified);
    let found: Vec<bool> = report.zones.iter().map(|z| z.found).collect();
    assert_eq!(found, [true, false, true, true]);
    assert!(report.zones[0].detail.is_none());
    assert!(
        report.zones[2]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("disabled")
    );
    assert!(
        report.zones[3]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("secondary")
    );
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 1);

    let wrong = client_with(&mock, "wrong-token", &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");

    // A zone answer about another zone is not taken for this one.
    mock.faults().push(Fault::on("GET", ZONE).respond(
        200,
        r#"{"data":{"id":9,"name":"example.net","active":true,"secondary":false}}"#,
    ));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
}

/// A write to a zone the account does not have is `ZoneNotFound` and writes nothing.
#[tokio::test]
async fn dnsimple_zone_not_found() {
    let (mock, client) = setup().await;
    let missing = dn("missing.example");
    let e = client
        .add_txt_value(
            &missing,
            &dn("_acme-challenge.missing.example"),
            &txt("v"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let e = client.list_rrsets(&missing).await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    // The zone vanished between the read and the create: the create's 404 is confirmed by a
    // read of the zone.
    let hook = mock.control().clone();
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || hook.remove_zone("example.org"))
            .status(404),
    );
    let e = add(&client, "v").await.unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
    assert!(mock.control().records().is_empty());
}

/// A 404 to a create, an update or a delete is "does not exist or no permission" (the
/// Overview): it is confirmed by a read, and when the zone or the record is still there the
/// refusal is returned as the provider stated it, not taken for a missing zone or record.
#[tokio::test]
async fn dnsimple_not_found_to_a_write_is_confirmed_by_a_read() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let denied = r#"{"message":"Not Found"}"#;
    // The TXT value create and the record create: the zone is there.
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(404, denied));
    let e = add(&client, "v").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
    mock.faults()
        .push(Fault::on("POST", RECORDS).respond(404, denied));
    let set = rr("www.example.org", RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &set, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    assert!(control.records().is_empty());

    // The update: the record is still there (a refusal) or gone (`Conflict`).
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    mock.faults()
        .push(Fault::on("PATCH", RECORD).respond(404, denied));
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PATCH", RECORD)
            .run(move || hook.delete_record(id))
            .respond(404, denied),
    );
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");

    // The deletes of both layers: the record is still there under its identifier.
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(404, denied));
    let e = client
        .delete_rrset(&zone(), &dn("www.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(stored(&mock, "www.example.org", "A"), ["192.0.2.1"]);
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("DELETE", RECORD).respond(404, denied));
    let e = remove(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(
            e,
            Error::Rejected {
                status: Some(404),
                ..
            }
        ),
        "{e:?}"
    );
    assert_eq!(control.txt_values(NAME), ["AAA"]);
}

/// Seconds since the Unix epoch, now.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// The documented quota answer (429, `X-RateLimit-Reset` as a Unix time, no `Retry-After`):
/// a read with a short wait waits and is repeated; a read whose window ends in an hour reports
/// the wait at once instead of sleeping; a write is sent once and reports the wait. The block
/// after failed authentications reports its `Retry-After`.
#[tokio::test]
async fn dnsimple_rate_limit() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // Learn the account first, so that only the listing meets the quota.
    client.list_zones().await.unwrap();

    // A short window: the read waits for it and is repeated once.
    control.exhaust_quota(unix_now() + 2);
    let hook = control.clone();
    mock.faults().push(
        Fault::on("GET", RECORDS)
            .skip(1)
            .run(move || hook.restore_quota())
            .pass(),
    );
    let started = std::time::Instant::now();
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 2);
    mock.faults().clear();

    // A window that ends in an hour: no inline sleep, no repeat, the wait reported.
    mock.log().clear();
    control.exhaust_quota(unix_now() + 3600);
    let started = std::time::Instant::now();
    let e = add(&client, "BBB").await.unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "{:?}",
        started.elapsed()
    );
    let wait = e.retry_after().unwrap();
    assert!(
        wait > Duration::from_secs(3590) && wait <= Duration::from_secs(3600),
        "{e:?}"
    );
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    assert_eq!(writes(&mock), 0);
    control.restore_quota();

    // A write meets the quota: sent once, the wait reported.
    mock.log().clear();
    let hook = control.clone();
    let reset = unix_now() + 20;
    mock.faults().push(
        Fault::on("POST", RECORDS)
            .run(move || hook.exhaust_quota(reset))
            .pass(),
    );
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    let wait = e.retry_after().unwrap();
    assert!(
        wait > Duration::from_secs(15) && wait <= Duration::from_secs(20),
        "{e:?}"
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 1);
    assert_eq!(control.txt_values(NAME), ["AAA"]);
    control.restore_quota();

    // The block after failed authentications, also for this valid token: `Retry-After` is read.
    mock.log().clear();
    control.block_failed_auth(3600, unix_now() + 3600);
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.retry_after(), Some(Duration::from_secs(3600)), "{e:?}");
    assert_eq!(mock.log().len(), 1);
    control.restore_quota();
    client.check(&[zone()]).await.unwrap();
}

/// Refusals carry the provider's message and its field errors; a 402 or 412 is `Rejected`.
#[tokio::test]
async fn dnsimple_refusals_are_rejected() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", RECORDS).respond(
        400,
        r#"{"message":"Validation failed","errors":{"ttl":["is not a number"]}}"#,
    ));
    let e = add(&client, "v").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.to_string().contains("ttl: is not a number"), "{e}");
    assert_eq!(e.provider_code(), None);
    for status in [402, 412] {
        mock.faults()
            .push(Fault::on("POST", RECORDS).respond(status, r#"{"message":"plan limit"}"#));
        let e = add(&client, "v").await.unwrap_err();
        assert!(
            matches!(e, Error::Rejected { status: Some(s), .. } if s == status),
            "{e:?}"
        );
    }
    mock.faults()
        .push(Fault::on("GET", RECORDS).always().status(503));
    let e = add(&client, "v").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn dnsimple_from_json_builds_the_client() {
    let mock = DnsimpleMock::start(Seed::standard()).await;
    let settings =
        serde_json::json!({"base_url": mock.base_url(), "account_id": 1010, "ttl": 60}).to_string();
    let client = AnyProvider::from_json(
        ProviderId::Dnsimple,
        &settings,
        &SecretString::from(format!(r#"{{"api_token":"{TOKEN}"}}"#)),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Dnsimple);
    assert_eq!(add(&client, "v").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().records()[0].ttl, 60);
    assert_eq!(mock.log().count(Some("GET"), WHOAMI), 0);
}

/// Only the token is required; the defaults are the documented production endpoint, no account
/// and a TTL of 120.
#[test]
fn dnsimple_minimal_configuration_builds() {
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let client = AnyProvider::from_json(
        ProviderId::Dnsimple,
        "{}",
        &SecretString::from(r#"{"api_token":"t"}"#.to_owned()),
        &ctx,
    )
    .unwrap();
    let text = format!("{client:?}");
    assert!(text.contains("https://api.dnsimple.com/v2"), "{text}");
    let config = DnsimpleConfig::default();
    assert_eq!(config.account_id, None);
    assert_eq!(config.ttl, RrsetTtl::from_secs(120).unwrap());
}

/// Configuration errors name the key, never the value.
#[test]
fn dnsimple_config_errors_name_no_value() {
    // A context without `loopback_only`, so that the default endpoint is accepted.
    let ctx = Context::new(zonewright::ContextOptions::default()).unwrap();
    let build = |settings: &str, credentials: &str| {
        AnyProvider::from_json(
            ProviderId::Dnsimple,
            settings,
            &SecretString::from(credentials.to_owned()),
            &ctx,
        )
    };
    let token = r#"{"api_token":"t0ken-value"}"#;
    for (settings, credentials, key) in [
        (r#"{"ttl":59}"#, token, "ttl"),
        (r#"{"ttl":259201}"#, token, "ttl"),
        (r#"{"ttl":"provider_default"}"#, token, "ttl"),
        (r#"{"account_id":0}"#, token, "account_id"),
        (r#"{"account_id":9223372036854775808}"#, token, "account_id"),
        (r#"{"base_url":"not a url"}"#, token, "base_url"),
        ("{}", r#"{"api_token":"   "}"#, "api_token"),
        ("{}", r#"{"token":"t0ken-value"}"#, "api_token"),
    ] {
        let e = build(settings, credentials).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{settings} {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(text.contains(key), "{settings}: {text}");
        assert!(!text.contains("t0ken-value"), "{text}");
    }
    let e = build(r#"{"account_id":"secret-ish"}"#, token).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config);
    assert!(!format!("{e:?}").contains("secret-ish"), "{e:?}");
}

/// The token is trimmed of surrounding whitespace before it is sent.
#[tokio::test]
async fn dnsimple_token_is_trimmed() {
    let mock = DnsimpleMock::start(Seed::standard()).await;
    let client = client_with(&mock, &format!("  {TOKEN}\n"), &context());
    client.check(&[zone()]).await.unwrap();
}

// ---- Record level ------------------------------------------------------------------------------

/// Every supported type through set, get and list with canonical equality: the apex, an IDN
/// name, a wildcard, a delegation, multi-value sets and a TXT value of a full character-string.
#[tokio::test]
async fn dnsimple_record_round_trips() {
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
            "example.org",
            RecordType::CAA,
            None,
            &[
                "0 issue \"letsencrypt.org\"",
                "128 iodef \"mailto:sec@example.org\"",
            ],
        ),
        rr("example.org", RecordType::TXT, None, &[&long, "\"v=1\""]),
    ];
    let default_ttl = Some(RrsetTtl::from_secs(120).unwrap());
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
        let expected = set.clone().with_ttl(set.ttl().or(default_ttl));
        let got = client
            .get_rrset(&zone(), set.name(), set.rtype())
            .await
            .unwrap();
        assert_eq!(got.as_ref(), Some(&expected), "{label}");
        assert!(got.unwrap().records().iter().all(RecordData::is_canonical));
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
        let expected = set.clone().with_ttl(set.ttl().or(default_ttl));
        assert!(listing.rrsets.contains(&expected), "{expected:?}");
    }

    // The members the API stores.
    let control = mock.control();
    let mx = control.records_at("example.org", "MX");
    assert!(
        mx.iter()
            .any(|r| r.content == "mail.example.org" && r.extra.priority == Some(10))
    );
    let srv = control.records_at("_sip._tcp.example.org", "SRV");
    assert!(
        srv.iter()
            .any(|r| r.content == "5 5060 sip.example.org" && r.extra.priority == Some(1))
    );
    assert_eq!(
        stored(&mock, "example.org", "CAA"),
        [
            "0 issue \"letsencrypt.org\"",
            "128 iodef \"mailto:sec@example.org\""
        ]
    );
    assert_eq!(
        stored(&mock, "www.example.org", "CNAME"),
        ["target.example.net"]
    );
    assert_eq!(
        stored(&mock, "xn--bcher-kva.example.org", "A"),
        ["192.0.2.3"]
    );
    assert!(
        control
            .records()
            .iter()
            .any(|r| r.name == "*" && r.rtype == "AAAA")
    );
    assert!(
        control
            .records()
            .iter()
            .all(|r| r.extra.regions == ["global"])
    );

    // A host name stated with a trailing dot by another writer reads as the same value.
    control.insert_record_with(
        "example.org",
        "other.example.org",
        "MX",
        "Mail.Example.org.",
        600,
        Extra {
            priority: Some(10),
            ..Extra::default()
        },
    );
    let other = rr(
        "other.example.org",
        RecordType::MX,
        None,
        &["10 mail.example.org."],
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .set_rrset(&zone(), &other, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), before);
}

/// `Expect::Absent` on an existing set and `Expect::Matches` on a different or missing one are
/// `PreconditionFailed` and write nothing; an expectation that holds lets the write through.
#[tokio::test]
async fn dnsimple_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    let original = control.records();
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
    let absent = rr(www, RecordType::TXT, None, &["\"v\""]);
    let e = client
        .set_rrset(&zone(), &absent, Expect::Matches(&absent))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), original);

    let current = rr(www, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.7"]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Matches(&wanted))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
}

/// A replacement creates the missing values before it deletes the surplus; a TTL change alone
/// updates the records in place with only the TTL; a CNAME is replaced in place.
#[tokio::test]
async fn dnsimple_replacement_order_and_updates() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    control.insert_record("example.org", www, "A", "192.0.2.2", 600);
    let replaced = rr(www, RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &replaced, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let methods: Vec<String> = mock
        .log()
        .entries()
        .iter()
        .filter(|r| r.method != Method::GET)
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(methods, ["POST", "DELETE"]);
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.2", "192.0.2.3"]);

    mock.log().clear();
    let retuned = replaced
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(3600).unwrap()));
    client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap();
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 2);
    for patch in &patches {
        assert_eq!(patch.body_json().unwrap(), serde_json::json!({"ttl": 3600}));
    }
    assert!(control.records_at(www, "A").iter().all(|r| r.ttl == 3600));

    control.insert_record(
        "example.org",
        "alias.example.org",
        "CNAME",
        "old.example.net",
        600,
    );
    mock.log().clear();
    let cname = rr(
        "alias.example.org",
        RecordType::CNAME,
        None,
        &["new.example.net."],
    );
    assert_eq!(
        client
            .set_rrset(&zone(), &cname, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let patches = mock.log().matching(Some("PATCH"), RECORD);
    assert_eq!(patches.len(), 1);
    assert_eq!(
        patches[0].body_json().unwrap(),
        serde_json::json!({"content": "new.example.net"})
    );
    assert_eq!(mock.log().count(Some("POST"), RECORDS), 0);
    assert_eq!(
        stored(&mock, "alias.example.org", "CNAME"),
        ["new.example.net"]
    );
}

/// The record-level create bodies with each type's members, the update keeping the regions it
/// does not send.
#[tokio::test]
async fn dnsimple_record_request_shapes() {
    let (mock, client) = setup().await;
    for (set, body) in [
        (
            rr(
                "example.org",
                RecordType::MX,
                None,
                &["10 mail.example.org."],
            ),
            serde_json::json!({
                "name": "", "type": "MX", "content": "mail.example.org", "ttl": 120,
                "priority": 10
            }),
        ),
        (
            rr(
                "_sip._udp.example.org",
                RecordType::SRV,
                Some(600),
                &["1 2 3 sip.example.org."],
            ),
            serde_json::json!({
                "name": "_sip._udp", "type": "SRV", "content": "2 3 sip.example.org", "ttl": 600,
                "priority": 1
            }),
        ),
        (
            rr(
                "example.org",
                RecordType::CAA,
                None,
                &["0 issue \"ca.example.net\""],
            ),
            serde_json::json!({
                "name": "", "type": "CAA", "content": "0 issue \"ca.example.net\"", "ttl": 120
            }),
        ),
    ] {
        client
            .set_rrset(&zone(), &set, Expect::Absent)
            .await
            .unwrap();
        let post = mock.log().matching(Some("POST"), RECORDS).pop().unwrap();
        assert_eq!(post.body_json().unwrap(), body);
    }
    mock.log().clear();
    client.list_rrsets(&zone()).await.unwrap();
    let list = mock.log().matching(Some("GET"), RECORDS).pop().unwrap();
    assert_eq!(list.query.as_deref(), Some("per_page=100&page=1"));
}

/// Records the provider marks as system records are listed and read, but a plan that would
/// change or delete one is refused before any write, and the TXT value layer does not delete
/// one either.
#[tokio::test]
async fn dnsimple_system_records_are_never_changed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone_defaults("example.org");
    let system = Extra {
        system: true,
        ..Extra::default()
    };
    control.insert_record_with(
        "example.org",
        "sys.example.org",
        "A",
        "192.0.2.1",
        600,
        system.clone(),
    );
    control.insert_record_with("example.org", NAME, "TXT", "AAA", 600, system);
    let original = control.records();

    let ns = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ns.records().len(), 4);
    for (set, expect) in [
        (
            rr("sys.example.org", RecordType::A, None, &["192.0.2.9"]),
            Expect::Any,
        ),
        (
            rr("sys.example.org", RecordType::A, Some(60), &["192.0.2.1"]),
            Expect::Any,
        ),
    ] {
        let e = client.set_rrset(&zone(), &set, expect).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &dn("sys.example.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    // The apex NS set and the SOA are refused before any request.
    mock.log().clear();
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), original);
}

/// A record limited to some regions makes its name and type not one rrset: reads and writes
/// are refused before any write, and the listing reports the set as skipped.
#[tokio::test]
async fn dnsimple_regional_records_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let regional = Extra {
        regions: vec!["SV1".into(), "IAD".into()],
        ..Extra::default()
    };
    control.insert_record("example.org", "geo.example.org", "A", "192.0.2.1", 600);
    control.insert_record_with(
        "example.org",
        "geo.example.org",
        "A",
        "192.0.2.2",
        600,
        regional.clone(),
    );
    control.insert_record_with("example.org", NAME, "TXT", "AAA", 600, regional);
    let original = control.records();

    let e = client
        .get_rrset(&zone(), &dn("geo.example.org"), RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = client
        .set_rrset(
            &zone(),
            &rr("geo.example.org", RecordType::A, None, &["192.0.2.3"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    let e = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(control.records(), original);

    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.is_empty(), "{:?}", listing.rrsets);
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
                NAME.to_owned() + ".",
                "TXT".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "geo.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
        ]
    );
}

/// The listing carries the provider's system records, a value it cannot parse as non-canonical
/// data, and reports what the model cannot hold: an unknown type, a name in a form the API does
/// not document, two CNAME records at one name.
#[tokio::test]
async fn dnsimple_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_zone_defaults("example.org");
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.1", 600);
    control.insert_record("example.org", "www.example.org", "A", "192.0.2.2", 300);
    control.insert_record("example.org", "odd.example.org", "A", "not an address", 300);
    control.insert_record("example.org", "x.example.org", "POOL", "a.example.net", 300);
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "a.example.net",
        300,
    );
    control.insert_record(
        "example.org",
        "two.example.org",
        "CNAME",
        "b.example.net",
        300,
    );
    control.insert_record("example.org", "bad name", "A", "192.0.2.9", 300);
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
    let ns = get("example.org", RecordType::NS).unwrap();
    assert_eq!(ns.records().len(), 4);
    assert_eq!(ns.records()[0].as_str(), "ns1.dnsimple-edge.test.");
    let soa = get("example.org", RecordType::SOA).unwrap();
    assert!(soa.records()[0].is_canonical());
    let odd = get("odd.example.org", RecordType::A).unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not an address");

    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by_key(|s| format!("{s:?}"));
    let mut expected = vec![
        (
            "example.org.".to_owned(),
            "A".to_owned(),
            SkipReason::UnsupportedName,
        ),
        (
            "two.example.org.".to_owned(),
            "CNAME".to_owned(),
            SkipReason::NotPlainRecords,
        ),
        (
            "x.example.org.".to_owned(),
            "POOL".to_owned(),
            SkipReason::UnknownType,
        ),
    ];
    expected.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(skipped, expected);
    assert_eq!(listing.rrsets.len(), 4);

    // The listing reads every page by number.
    control.set_page_cap(2);
    let paged = client.list_rrsets(&zone()).await.unwrap();
    assert_eq!(paged.rrsets, listing.rrsets);
}

/// Values the client has no established encoding for are refused before any write; a value the
/// provider holds already is never re-encoded.
#[tokio::test]
async fn dnsimple_values_without_an_encoding_are_refused() {
    let (mock, client) = setup().await;
    for set in [
        rr("example.org", RecordType::MX, None, &["0 ."]),
        rr("t.example.org", RecordType::TXT, None, &["\"two words\""]),
        rr(
            "example.org",
            RecordType::CAA,
            None,
            &["1 issue \"ca.example.net\""],
        ),
        rr(
            "example.org",
            RecordType::CAA,
            None,
            &["0 issue \"ca.example.net; a=1\""],
        ),
    ] {
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{set:?}: {e:?}");
    }
    let e = client
        .set_rrset(
            &zone(),
            &rr("t.example.org", RecordType::TLSA, None, &["3 1 1 0a1b"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::UnsupportedRecordType, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Record writes that carry no condition are sent once for every failing status; the delete by
/// identifier is retried after a 502 only.
#[tokio::test]
async fn dnsimple_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    let set = rr(www, RecordType::A, None, &["192.0.2.1"]);
    let statuses = || {
        [
            (502, ErrorKind::Transient),
            (429, ErrorKind::RateLimited),
            (401, ErrorKind::Auth),
            (403, ErrorKind::Forbidden),
            (400, ErrorKind::Rejected),
        ]
    };
    for (status, kind) in statuses() {
        mock.log().clear();
        let fault = Fault::on("POST", RECORDS);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
        let e = client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("POST"), RECORDS), 1, "{status}");
        assert!(control.records().is_empty());
    }
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    let retuned = set
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(600).unwrap()));
    for (status, kind) in statuses() {
        mock.log().clear();
        let fault = Fault::on("PATCH", RECORD);
        mock.faults().push(if status == 429 {
            fault.rate_limited("1")
        } else {
            fault.status(status)
        });
        let e = client
            .set_rrset(&zone(), &retuned, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
        assert_eq!(mock.log().count(Some("PATCH"), RECORD), 1, "{status}");
    }
    // An update answered 404 after the record went away: nothing was written.
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults().push(
        Fault::on("PATCH", RECORD)
            .run(move || hook.delete_record(id))
            .status(404),
    );
    let e = client
        .set_rrset(&zone(), &retuned, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
    for (fault, kind) in [
        (
            Fault::on("DELETE", RECORD).rate_limited("120"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("DELETE", RECORD).status(401), ErrorKind::Auth),
        (Fault::on("DELETE", RECORD).status(400), ErrorKind::Rejected),
    ] {
        mock.log().clear();
        mock.faults().push(fault);
        let e = client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        assert_eq!(mock.log().count(Some("DELETE"), RECORD), 1);
    }
    mock.log().clear();
    mock.faults().push(Fault::on("DELETE", RECORD).status(502));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(mock.log().count(Some("DELETE"), RECORD), 2);
}

/// A record delete answered 404 reads again: gone is done, found again under a new identifier
/// is `Conflict`.
#[tokio::test]
async fn dnsimple_record_delete_not_found_reads_again() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let www = "www.example.org";
    control.insert_record("example.org", www, "A", "192.0.2.1", 600);
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.recreate_zone("example.org");
    }));
    let e = client
        .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert_eq!(stored(&mock, www, "A"), ["192.0.2.1"]);
    let id = control.records()[0].id;
    let hook = control.clone();
    mock.faults().push(Fault::on("DELETE", RECORD).run(move || {
        hook.delete_record(id);
    }));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(www), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The provider of the live tests.
const LIVE: ProviderId = ProviderId::Dnsimple;

/// The smallest and the largest TTL the client accepts (`TtlSupport::PerRecord` of its
/// metadata).
fn live_ttl_bounds() -> (u32, u32) {
    match LIVE.meta().capabilities.ttl {
        zonewright::TtlSupport::PerRecord { min, max }
        | zonewright::TtlSupport::PerRrset { min, max } => (min, max),
        _ => panic!("the client's TTL is not a range"),
    }
}

/// The connection check (`whoami`, then the zone), the zone listing and the record listing;
/// writes nothing (`common::live::read_only`). Requests: `GET /whoami`, `GET /{account}/zones/
/// {zone}`, `GET /{account}/zones` and `GET /{account}/zones/{zone}/records`, one per page of 100.
/// No name server is asked. Expected duration (estimate, no run yet): a few seconds. Leaves
/// nothing behind. Not applicable: none. Not covered: a listing of more than one page, unless the
/// zone holds more than 100 records (probe P5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_dnsimple_read_only() {
    common::live::read_only(LIVE).await;
}

/// The apex test in the throwaway zone the maintainer names in `ZONEWRIGHT_LIVE_DNSIMPLE_APEX_ZONE`
/// (`common::live::apex`): refused when it equals, contains or lies within the zone of the series,
/// or when the public DNS delegates it; the steps of `common::apex::apex_steps`; everything they
/// changed put back afterwards, also when the body failed. `get_soa`; the apex NS records widened
/// by a name server outside the zone and put back through the zone NS records endpoint (Public
/// Beta; an account without the name server sets feature gets `412`); whether the records it writes
/// come back as system records is what the first run shows. No run exists: about 15 requests (an
/// estimate).
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_dnsimple_apex() {
    common::live::apex(ProviderId::Dnsimple).await;
}

/// A zone the account does not hold (the check and a read in it), an AAAA and an NS set (a
/// delegation of a name of the test's own to a name server outside the zone) written and read
/// back, and an A set with the smallest (60) and one with the largest (259200) TTL the client
/// accepts (`common::live::probes`). The bounds are the client's assumption from the web record
/// editor (`src/providers/dnsimple/config.rs`): a refusal of one is printed as an observation, and
/// counts when it is `InvalidInput` or `Rejected`.
///
/// Writes four sets under `<prefix>-<16 hex digits>` and deletes them by name and type afterwards,
/// also when a step failed. Requests: `whoami` and the zone lookup of the check, a read with the
/// `type` filter and one `POST` per record for each create, a read per set, and a read and a
/// `DELETE` per record for the cleanup: about 25. No name server is asked (`TESTING_PROVIDERS.md`,
/// section 4, rule 7). Expected duration (estimate, no run yet): under a minute. Leaves nothing
/// behind. Not applicable: none. Not covered: the API's answer to a TTL outside the client's
/// range (the client never sends one; probe P3).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_dnsimple_probes() {
    common::live::probes(LIVE).await;
}

/// Adds and removes two plain TXT values at the generated name `_zw-live-<16 hex digits>` with
/// the value operations: `Created`, `Appended`, `AlreadyPresent`, then `Removed`, `NotPresent`,
/// `RrsetDeleted`.
///
/// Writes: two TXT records, each its own record with an identifier (`POST …/records`, the TTL of
/// the settings), and their removal (`DELETE …/records/{id}`). Requests: `whoami` and the zone
/// lookup of the check; for each operation a read of the zone's TXT records (`GET …/records?type=
/// TXT`, one per page of 100) and at most one write: about 14 with the cleanup. Name servers: the
/// TXT set is asked for exactly the two values after the adds and for no set after the removals,
/// each wait up to the provider's propagation timeout (60 s). Expected duration (estimate, no run
/// yet): under 30 s, at most about 2.5 minutes. The cleanup removes exactly the values the test
/// added, also when the body failed; nothing is left behind. Not applicable: none. Not covered:
/// none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_dnsimple_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(LIVE);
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
            let [a, b] = &values;
            for (value, expected) in [
                (a, AddOutcome::Created),
                (b, AddOutcome::Appended),
                (b, AddOutcome::AlreadyPresent),
            ] {
                assert_eq!(
                    common::live::settle_value(
                        TEST,
                        "add",
                        &client,
                        &zone,
                        &name,
                        value,
                        true,
                        expected,
                        || client.add_txt_value(&zone, &name, value, None),
                    )
                    .await
                    .unwrap(),
                    expected
                );
            }
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                LIVE,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            for (value, expected) in [
                (a, RemoveOutcome::Removed),
                (a, RemoveOutcome::NotPresent),
                (b, RemoveOutcome::RrsetDeleted),
            ] {
                assert_eq!(
                    common::live::settle_value(
                        TEST,
                        "removal",
                        &client,
                        &zone,
                        &name,
                        value,
                        false,
                        expected,
                        || client.remove_txt_value(&zone, &name, value),
                    )
                    .await
                    .unwrap(),
                    expected
                );
            }
            common::live::dns(
                LIVE,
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

/// The methods of the writes (anything but a `GET`) the clients of this process sent since
/// `mark` of the live request log.
fn live_writes_since(mark: usize) -> Vec<String> {
    common::live::log()
        .since(mark)
        .into_iter()
        .map(|sent| sent.method)
        .filter(|method| method != "GET")
        .collect()
}

/// At the generated name `_zw-live-<16 hex digits>`: an A set of two records created with the
/// smallest TTL (60), read back equal, found in the listing; set again unchanged without a
/// write; replaced by a set that keeps one record and loses the other (stated without a TTL,
/// so it keeps 60: one `POST`, then one `DELETE`); its TTL alone changed to 120 and back to 60
/// (one `PATCH` per record each, with only `ttl`); a TXT set of one plain value created; both
/// deleted with `Expect::Matches`.
///
/// Requests: `whoami` (the first operation reads the account of an account token, unless the
/// settings name it); for every operation a read of the zone's records of the type (`GET
/// …/records?type=`, one per page of 100) and its writes; one listing of the zone: about 30 with
/// the cleanup. Name servers, each wait up to the provider's propagation timeout (60 s): the A
/// set after its create, after the replacement and after the changes of the TTL; the TXT set
/// after its create; neither set after the deletes. Expected duration (estimate, no run yet):
/// under a minute, at most about 6 minutes. The cleanup deletes the A and the TXT set of the name
/// by name and type, also when the body failed; nothing is left behind. Not applicable: none.
/// Not covered: none.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
// The output of a live run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn live_dnsimple_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(LIVE);
    let (min, _) = live_ttl_bounds();
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("_zw-live-{tag:016x}")).unwrap();
    let set = |rtype: RecordType, ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            rtype,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rdata(rtype, t)),
        )
        .unwrap()
    };
    let a1 = set(RecordType::A, Some(min), &["192.0.2.1", "192.0.2.2"]);
    let a2 = set(RecordType::A, None, &["192.0.2.2", "192.0.2.3"]);
    let txt_set = set(
        RecordType::TXT,
        Some(min),
        &[&format!("\"zw-live-{tag:016x}-record\"")],
    );
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        let (a1, a2, txt_set) = (a1.clone(), a2.clone(), txt_set.clone());
        tokio::spawn(async move {
            let log = common::live::log();
            let served = |rtype: RecordType, records: &[RecordData]| {
                common::live::dns(
                    LIVE,
                    &zone,
                    &name,
                    rtype,
                    common::live::Dns::Exact(records.to_vec()),
                )
            };
            // Create, read, ask.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &a1,
                    SetOutcome::Created,
                    || { client.set_rrset(&zone, &a1, Expect::Absent) }
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let read = client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read, a1);
            served(RecordType::A, a1.records()).await;
            // An unchanged repeat sends no write.
            let mark = log.mark();
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "unchanged repeat",
                    &client,
                    &zone,
                    &a1,
                    SetOutcome::Unchanged,
                    || client.set_rrset(&zone, &a1, Expect::Any),
                )
                .await
                .unwrap(),
                SetOutcome::Unchanged
            );
            assert_eq!(live_writes_since(mark), Vec::<String>::new());
            // One member kept, one lost; the TTL kept.
            let mark = log.mark();
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "replacement",
                    &client,
                    &zone,
                    &a2,
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &a2, Expect::Matches(&read))
                )
                .await
                .unwrap(),
                SetOutcome::Replaced
            );
            eprintln!(
                "live: {TEST}: the replacement wrote {:?}",
                live_writes_since(mark)
            );
            let read = client
                .get_rrset(&zone, &name, RecordType::A)
                .await
                .unwrap()
                .unwrap();
            assert!(read.same_records(&a2), "{read:?}");
            assert_eq!(read.ttl(), a1.ttl());
            served(RecordType::A, a2.records()).await;
            // The TTL alone, to 120 and back to the smallest.
            let mut current = read;
            for secs in [120, min] {
                let retuned = current
                    .clone()
                    .with_ttl(Some(RrsetTtl::from_secs(secs).unwrap()));
                let mark = log.mark();
                assert_eq!(
                    common::live::settle_set(
                        TEST,
                        "TTL change",
                        &client,
                        &zone,
                        &retuned,
                        SetOutcome::Replaced,
                        || client.set_rrset(&zone, &retuned, Expect::Matches(&current))
                    )
                    .await
                    .unwrap(),
                    SetOutcome::Replaced
                );
                assert_eq!(live_writes_since(mark), ["PATCH", "PATCH"]);
                current = client
                    .get_rrset(&zone, &name, RecordType::A)
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(current, retuned);
            }
            served(RecordType::A, current.records()).await;
            // A second type at the name, and the listing.
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "create",
                    &client,
                    &zone,
                    &txt_set,
                    SetOutcome::Created,
                    || client.set_rrset(&zone, &txt_set, Expect::Absent)
                )
                .await
                .unwrap(),
                SetOutcome::Created
            );
            let listing = client.list_rrsets(&zone).await.unwrap();
            assert!(listing.rrsets.contains(&txt_set), "{:?}", listing.rrsets);
            assert!(listing.rrsets.contains(&current), "{:?}", listing.rrsets);
            served(RecordType::TXT, txt_set.records()).await;
            // Deletes, each with the set as read.
            for (rtype, expected) in [(RecordType::A, &current), (RecordType::TXT, &txt_set)] {
                assert_eq!(
                    common::live::settle_delete(
                        TEST,
                        "delete",
                        &client,
                        &zone,
                        &name,
                        rtype,
                        DeleteOutcome::Deleted,
                        || client.delete_rrset(&zone, &name, rtype, Expect::Matches(expected))
                    )
                    .await
                    .unwrap(),
                    DeleteOutcome::Deleted
                );
                assert_eq!(client.get_rrset(&zone, &name, rtype).await.unwrap(), None);
            }
            served(RecordType::A, &[]).await;
            served(RecordType::TXT, &[]).await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);

    // Cleanup: the two rrsets of the generated name, which only this test wrote to.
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

/// `common::live::dns` as a result instead of a panic, so that a test which collects its
/// findings goes on after a name the servers do not serve as expected. The helper prints each
/// server's last answer itself.
async fn live_served(
    zone: &DomainName,
    name: &DomainName,
    rtype: RecordType,
    expected: common::live::Dns,
) -> bool {
    let (zone, name) = (zone.clone(), name.clone());
    tokio::spawn(async move {
        common::live::dns(LIVE, &zone, &name, rtype, expected).await;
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

/// [`live_observe`] when the run asks the name servers; otherwise the question is printed as
/// not asked.
// The output of a live run is its record.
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
        eprintln!("live: observe: NOT ASKED for {name} {rtype} (no name servers in this run)");
    }
}

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with, 120 (the client's default) when they have none.
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_DNSIMPLE_SETTINGS")).unwrap();
    let secs = settings.get("ttl").map_or(120, |ttl| {
        u32::try_from(ttl.as_u64().expect("the ttl of the settings is a number")).unwrap()
    });
    RrsetTtl::from_secs(secs).unwrap()
}

/// `labels` (one or more, dot-separated; empty for the label itself) below `base`.
fn owner_of(base: &DomainName, labels: &str) -> DomainName {
    labels
        .rsplit('.')
        .filter(|label| !label.is_empty())
        .fold(base.clone(), |name, label| name.prepend(label).unwrap())
}

/// What `live_dnsimple_assumptions` and its twin write: the sets of every type, under one
/// generated label `<prefix>-<16 hex digits>` of `zone`, and the two sets of the experiment under a
/// second one.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    sets: Vec<RrSet>,
    /// The values of the TXT set a replacement keeps.
    txt_kept: Vec<Txt>,
    experiment: [RrSet; 2],
    /// Every name and type a step may write at; the inputs the client refuses are not in it
    /// (`TESTING_PROVIDERS.md`, section 4, rule 4).
    created: Vec<(DomainName, RecordType)>,
    /// The TTL a set written without one gets: the `ttl` of the client's settings.
    setting_ttl: RrsetTtl,
}

impl Plan {
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let capabilities = LIVE.meta().capabilities;
        let (min, _) = live_ttl_bounds();
        let zone = zone.clone();
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(base, zone);
        let owner = |labels: &str| owner_of(&base, labels);
        let short = Some(RrsetTtl::from_secs(min).unwrap());
        let set = |labels: &str, rtype: RecordType, ttl: Option<RrsetTtl>, texts: &[String]| {
            RrSet::new(
                owner(labels),
                rtype,
                ttl,
                texts.iter().map(|t| rdata(rtype, t)),
            )
            .unwrap()
        };
        let texts = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let host = owner("host");
        // The client writes plain TXT values only (`Txt::is_plain`, `txt_plain_only`): a `;`
        // and `=` inside, and exactly 255 octets, are the classes of item 2 within that rule.
        // The others are refusals of item 7.
        let txt_kept = vec![
            txt(&format!("v=DKIM1;k=rsa;p={tag}")),
            txt(&"z".repeat(255)),
        ];
        let txt_values: Vec<Txt> = [txt(&format!("zw-live-{tag}-a"))]
            .into_iter()
            .chain(txt_kept.iter().cloned())
            .collect();
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                "host",
                RecordType::A,
                short,
                &texts(&["192.0.2.1", "192.0.2.2"]),
            ),
            set("*.wild", RecordType::A, short, &texts(&["192.0.2.20"])),
            set(
                "v6",
                RecordType::AAAA,
                short,
                &texts(&["2001:db8::10", "2001:db8::11"]),
            ),
            set(
                "",
                RecordType::CAA,
                short,
                &texts(&[
                    "0 issue \"letsencrypt.org\"",
                    "0 issuewild \"ca.example.net\"",
                    "0 iodef \"mailto:security@example.net\"",
                ]),
            ),
            set(
                "caa-critical",
                RecordType::CAA,
                short,
                &texts(&["128 issue \"ca.example.net\""]),
            ),
            set(
                "alias",
                RecordType::CNAME,
                short,
                &texts(&["target.example.net."]),
            ),
            set("alias-in", RecordType::CNAME, short, &[host.to_string()]),
            set("alias-apex", RecordType::CNAME, short, &[zone.to_string()]),
            set(
                "mx",
                RecordType::MX,
                short,
                &[format!("10 {host}"), "20 mx.example.net.".to_owned()],
            ),
            set("mx-apex", RecordType::MX, short, &[format!("10 {zone}")]),
            // A name server outside the zone and one inside it that has an address record.
            set(
                "sub",
                RecordType::NS,
                short,
                &[host.to_string(), "ns.zw-live.example.net.".to_owned()],
            ),
            set("sub-apex", RecordType::NS, short, &[zone.to_string()]),
            set(
                "_svc._tcp",
                RecordType::SRV,
                short,
                &[
                    format!("10 20 5060 {host}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                "_apex._tcp",
                RecordType::SRV,
                short,
                &[format!("10 20 5060 {zone}")],
            ),
            RrSet::new(
                owner("txt"),
                RecordType::TXT,
                short,
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
            // Without a TTL: the `ttl` of the settings.
            set("ttl-setting", RecordType::A, None, &texts(&["192.0.2.30"])),
        ];
        // Every type the capabilities say the client writes has a set, and only those.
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
        // The experiment of item 11, under a label of its own.
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            RrSet::new(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                short,
                [rdata(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
            RrSet::new(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                short,
                [rdata(RecordType::A, "192.0.2.41")],
            )
            .unwrap(),
        ];
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        // The value two clients add at once (item 8).
        created.push((owner("race"), RecordType::TXT));
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        Plan {
            zone,
            base,
            tag,
            sets,
            txt_kept,
            experiment,
            created,
            setting_ttl,
        }
    }

    /// The generated labels everything is written under.
    fn labels(&self) -> [DomainName; 2] {
        [
            self.base.clone(),
            self.experiment[0].name().parent().unwrap(),
        ]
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

    /// The methods of the writes (anything but a `GET`) since `mark`, in order.
    fn writes(&self, mark: usize) -> Vec<String> {
        self.since(mark)
            .into_iter()
            .map(|(method, _)| method)
            .filter(|method| method != "GET")
            .collect()
    }
}

/// What the name servers are asked about a set the API holds (`present`) or no longer holds:
/// exactly the set, or no such rrset.
fn live_question(set: &RrSet, present: bool) -> common::live::Dns {
    if present {
        common::live::Dns::Exact(set.records().to_vec())
    } else {
        common::live::Dns::Exact(Vec::new())
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_dnsimple_assumptions` against the live API and by
/// `dnsimple_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    /// Name-server questions that may fail before the rest are skipped.
    const DNS_FAILURES: usize = 2;
    let Plan {
        zone,
        base,
        tag,
        sets,
        txt_kept,
        experiment,
        setting_ttl,
        ..
    } = plan;
    let (min, max) = live_ttl_bounds();
    let owner = |labels: &str| owner_of(&base, labels);
    let short = Some(RrsetTtl::from_secs(min).unwrap());
    let longer = Some(RrsetTtl::from_secs(120).unwrap());
    let propagation = LIVE
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    let log = &requests;
    let start = log.mark();
    let live_sent = |mark: usize| requests.sent(mark);
    let live_writes = |mark: usize| requests.writes(mark);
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
    // Asks the name servers, unless too many questions failed already.
    macro_rules! served {
        ($set:expr, $present:expr, $when:expr) => {{
            let set: &RrSet = $set;
            let what = format!("{} {} {}", set.name(), set.rtype(), $when);
            if set.rtype() == RecordType::NS {
                eprintln!(
                    "live: {TEST}: NOT APPLICABLE: the name servers for {what}: a delegation is \
                     answered with a referral; it is read through the API only"
                );
            } else if !dns {
                eprintln!("live: dns: NOT ASKED for {what} (no name servers in this run)");
            } else if dns_failures >= DNS_FAILURES {
                eprintln!("live: dns: NOT ASKED for {what} (two waits failed already)");
                note(
                    false,
                    format!("not asked at the name servers ({what}): earlier waits failed"),
                );
            } else if !live_served(&zone, set.name(), set.rtype(), live_question(set, $present))
                .await
            {
                dns_failures += 1;
                note(
                    false,
                    format!("the name servers do not answer as expected: {what}"),
                );
            }
        }};
    }
    let host = owner("host");

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await;
    eprintln!("live: {TEST}: the check: {report:?}");
    note(
        matches!(&report, Ok(r) if r.credentials_verified && r.zones.first().is_some_and(|z| z.found)),
        "the check does not find the zone with the credentials verified".to_owned(),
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
    match &apex_ns {
        Ok(Some(apex_ns)) => {
            note(
                apex_ns.records().iter().all(RecordData::is_canonical),
                "the zone's NS rrset holds non-canonical data".to_owned(),
            );
            // An observation (`TESTING_PROVIDERS.md`, section 5, item 5): the set the API
            // lists and what each server answers can differ.
            eprintln!("live: {TEST}: the zone's NS rrset at the name servers, an observation");
            observe_if(
                dns,
                &zone,
                &zone,
                RecordType::NS,
                apex_ns.records().to_vec(),
                Duration::from_secs(5),
            )
            .await;
        }
        other => {
            note(
                false,
                format!("the zone's NS rrset does not read as a set: {other:?}"),
            );
        }
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
    // `written` holds each set as the API is expected to hold it from here on.
    let mut written: Vec<RrSet> = Vec::new();
    for set in &sets {
        let (name, rtype) = (set.name(), set.rtype());
        let expected = set.clone().with_ttl(set.ttl().or(Some(setting_ttl)));
        let mark = log.mark();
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
            "live: {TEST}: create {name} {rtype} TTL {:?} {:?}: {outcome:?}, sent {}",
            set.ttl(),
            set.records(),
            live_sent(mark)
        );
        if !note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("create {name} {rtype}: {outcome:?}"),
        ) {
            common::live::not_asked(TEST, name, rtype, "its create failed");
            continue;
        }
        let writes = live_writes(mark);
        note(
            writes.len() == set.records().len() && writes.iter().all(|m| m == "POST"),
            format!("create {name} {rtype} is not one POST per record: {writes:?}"),
        );
        written.push(expected.clone());
        let mark = log.mark();
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: read {name} {rtype}: {read:?}, sent {}",
            live_sent(mark)
        );
        let equal = matches!(&read, Ok(Some(read)) if read.same_records(set)
            && read.records().iter().all(RecordData::is_canonical));
        note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == expected.ttl(),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {:?}",
                    set.ttl(),
                    read.ttl(),
                    expected.ttl()
                ),
            );
        }
        if !equal {
            common::live::not_asked(TEST, name, rtype, "it does not read back as written");
            continue;
        }
        let mark = log.mark();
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
            live_sent(mark)
        );
        note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && live_writes(mark).is_empty(),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }

    // 3. The listing of the zone.
    let mark = log.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?}, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        live_sent(mark)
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
                .filter(|l| l.name().is_within(&base))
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
                // The TTL is compared for the sets written with a number; the one written
                // without is compared by its records.
                let explicit = sets.iter().any(|s| {
                    s.name() == set.name() && s.rtype() == set.rtype() && s.ttl().is_some()
                });
                note(
                    below.iter().any(|l| {
                        l.name() == set.name()
                            && l.rtype() == set.rtype()
                            && l.same_records(set)
                            && (!explicit || l.ttl() == set.ttl())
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

    // 4. The name servers, the wildcard asked by its own name.
    for set in &written {
        served!(set, true, "as created");
    }

    // 5. Replacements without a TTL: the set keeps the one it has.
    let data = |rtype: RecordType, text: &str| rdata(rtype, text);
    let replacements: Vec<(&str, RecordType, Vec<RecordData>)> = vec![
        (
            "host",
            RecordType::A,
            vec![
                data(RecordType::A, "192.0.2.2"),
                data(RecordType::A, "192.0.2.3"),
            ],
        ),
        (
            "v6",
            RecordType::AAAA,
            vec![
                data(RecordType::AAAA, "2001:db8::11"),
                data(RecordType::AAAA, "2001:db8::12"),
            ],
        ),
        (
            "alias",
            RecordType::CNAME,
            vec![data(RecordType::CNAME, host.as_str())],
        ),
        (
            "mx",
            RecordType::MX,
            vec![
                data(RecordType::MX, &format!("30 {host}")),
                data(RecordType::MX, "20 mx.example.net."),
            ],
        ),
        (
            "_svc._tcp",
            RecordType::SRV,
            vec![
                data(RecordType::SRV, &format!("10 20 5062 {host}")),
                data(RecordType::SRV, "20 0 5061 sip.example.net."),
            ],
        ),
        (
            "sub",
            RecordType::NS,
            vec![
                data(RecordType::NS, host.as_str()),
                data(RecordType::NS, "ns2.zw-live.example.net."),
            ],
        ),
        (
            "",
            RecordType::CAA,
            vec![
                data(RecordType::CAA, "0 issue \"letsencrypt.org\""),
                data(RecordType::CAA, "0 issuewild \";\""),
                data(RecordType::CAA, "0 iodef \"mailto:security@example.net\""),
            ],
        ),
        (
            "txt",
            RecordType::TXT,
            [txt(&format!("zw-live-{tag}-b"))]
                .iter()
                .chain(&txt_kept)
                .map(|v| v.to_data().unwrap())
                .collect(),
        ),
    ];
    for (labels, rtype, records) in replacements {
        let name = owner(labels);
        let Some(slot) = written
            .iter_mut()
            .find(|w| w.name() == &name && w.rtype() == rtype)
        else {
            eprintln!("live: {TEST}: NOT ASKED: the replacement of {name} {rtype}: not created");
            continue;
        };
        let after = RrSet::new(name.clone(), rtype, None, records).unwrap();
        let mark = log.mark();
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
            live_sent(mark)
        );
        let writes = live_writes(mark);
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(&after));
        note(
            ok,
            format!("the replacement of {name} {rtype} did not hold: {outcome:?}"),
        );
        if let Ok(Some(read)) = &read {
            note(
                read.ttl() == slot.ttl(),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {:?}",
                    read.ttl(),
                    slot.ttl()
                ),
            );
        }
        // A CNAME is changed in place; every other set gets its new records before the old
        // ones go (`records.rs`).
        let first_delete = writes.iter().position(|m| m == "DELETE");
        let last_create = writes.iter().rposition(|m| m == "POST");
        note(
            if rtype == RecordType::CNAME {
                writes == ["PATCH"]
            } else {
                !matches!((last_create, first_delete), (Some(c), Some(d)) if d < c)
            },
            format!(
                "the replacement of {name} {rtype} is not one PATCH (CNAME) or creates before \
                 deletes: {writes:?}"
            ),
        );
        if !ok {
            common::live::not_asked(TEST, &name, rtype, "its replacement failed");
            continue;
        }
        // What the set holds from here on, for the items below.
        *slot = after.with_ttl(slot.ttl());
        let set = slot.clone();
        served!(&set, true, "as replaced");
    }

    // 6. A change of the TTL alone on a set of every writable type: one `PATCH` per record with
    // only `ttl`, 60 to 120 and back.
    let ttl_sets: [(&str, RecordType); 8] = [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("mx", RecordType::MX),
        ("sub", RecordType::NS),
        ("_svc._tcp", RecordType::SRV),
        ("txt", RecordType::TXT),
    ];
    let mut ttl_failed: Vec<(DomainName, RecordType)> = Vec::new();
    for (labels, rtype) in ttl_sets {
        for ttl in [longer, short] {
            let name = owner(labels);
            let Some(slot) = written
                .iter_mut()
                .find(|w| w.name() == &name && w.rtype() == rtype)
            else {
                continue;
            };
            let retuned = slot.clone().with_ttl(ttl);
            let mark = log.mark();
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
                "live: {TEST}: TTL alone on {name} {rtype}, {:?} to {ttl:?}: {outcome:?}, sent {}",
                slot.ttl(),
                live_sent(mark)
            );
            let writes = live_writes(mark);
            let read = client.get_rrset(&zone, &name, rtype).await;
            eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
            if !note(
                matches!(outcome, Ok(SetOutcome::Replaced))
                    && matches!(&read, Ok(Some(read)) if read == &retuned),
                format!(
                    "a change of the TTL of {name} {rtype} to {ttl:?} did not leave the set with \
                     its records and the new TTL: {outcome:?}, then {read:?}"
                ),
            ) {
                ttl_failed.push((name.clone(), rtype));
            }
            note(
                writes.len() == retuned.records().len() && writes.iter().all(|m| m == "PATCH"),
                format!(
                    "a change of the TTL of {name} {rtype} is not one PATCH per record: {writes:?}"
                ),
            );
            // Whatever the read shows is what the next step starts from.
            if let Ok(Some(read)) = &read {
                *slot = slot.clone().with_ttl(read.ttl());
            }
        }
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: every record has a TTL of its own (`provider_default_ttl` is `Absent`)"
    );
    for (labels, rtype) in ttl_sets {
        let name = owner(labels);
        if ttl_failed.contains(&(name.clone(), rtype)) {
            common::live::not_asked(TEST, &name, rtype, "a change of its TTL failed");
            continue;
        }
        if let Some(set) = written
            .iter()
            .find(|w| w.name() == &name && w.rtype() == rtype)
            .cloned()
        {
            served!(&set, true, "after the TTL changes");
        }
    }

    // 7. What the client refuses before any write. Nothing of it is written, so none of its
    // names is in the cleanup list.
    let item = log.mark();
    {
        let refused = owner("refused");
        let outside = DomainName::parse(&format!("zw-live-{tag}.invalid")).unwrap();
        let a = |name: &DomainName, ttl: Option<RrsetTtl>| {
            RrSet::new(
                name.clone(),
                RecordType::A,
                ttl,
                [data(RecordType::A, "192.0.2.50")],
            )
            .unwrap()
        };
        let one = |rtype: RecordType, text: &str| {
            RrSet::new(refused.clone(), rtype, short, [data(rtype, text)]).unwrap()
        };
        let plain = txt(&format!("zw-live-{tag}-refused"));
        let outside_zone = [ErrorKind::NameOutsideZone];
        let invalid = [ErrorKind::InvalidInput];
        let unsupported = [ErrorKind::UnsupportedRecordType];
        let read_only = [ErrorKind::InvalidInput, ErrorKind::UnsupportedRecordType];
        let below = Some(RrsetTtl::from_secs(min - 1).unwrap());
        let above = Some(RrsetTtl::from_secs(max + 1).unwrap());
        let provider_default = Some(RrsetTtl::ProviderDefault);
        // The TXT classes the client does not write (`Txt::is_plain`).
        let odd_values: Vec<(&str, Txt)> = vec![
            ("a space inside", txt(&format!("zw-live {tag}"))),
            (
                "a double quote inside",
                txt(&format!("zw-live-{tag}-say-\"hi\"")),
            ),
            (
                "double quotes at both ends",
                txt(&format!("\"zw-live-{tag}\"")),
            ),
            ("a backslash", txt(&format!("zw-live-{tag}-back\\slash"))),
            (
                "text outside ASCII",
                txt(&format!("zw-live-{tag}-caf\u{e9}")),
            ),
            ("256 octets", txt(&"z".repeat(256))),
            ("no octet", Txt::new(Vec::new()).unwrap()),
        ];
        let mut inputs: Vec<(String, RrSet, &[ErrorKind])> = vec![
            (
                "a name outside the zone".to_owned(),
                a(&outside, short),
                &outside_zone,
            ),
            (
                format!("a TTL of {}", min - 1),
                a(&refused, below),
                &invalid,
            ),
            (
                format!("a TTL of {}", max + 1),
                a(&refused, above),
                &invalid,
            ),
            (
                "the provider's default TTL".to_owned(),
                a(&refused, provider_default),
                &invalid,
            ),
            ("a null MX".to_owned(), one(RecordType::MX, "0 ."), &invalid),
            (
                "an SRV \"no service\"".to_owned(),
                one(RecordType::SRV, "0 0 0 ."),
                &invalid,
            ),
            (
                "an SRV with the root as target and a port".to_owned(),
                one(RecordType::SRV, "1 0 5060 ."),
                &invalid,
            ),
            (
                "a CNAME target with a backslash escape".to_owned(),
                one(RecordType::CNAME, "a\\.b.example.net."),
                &invalid,
            ),
            (
                "a CAA value with parameters".to_owned(),
                one(RecordType::CAA, "0 issue \"ca.example.net; account=12345\""),
                &invalid,
            ),
            (
                "CAA flags other than 0 and 128".to_owned(),
                one(RecordType::CAA, "1 issue \"ca.example.net\""),
                &invalid,
            ),
            (
                "a CAA tag outside the CAA article's list".to_owned(),
                one(RecordType::CAA, "0 tbs \"ca.example.net\""),
                &invalid,
            ),
            (
                "an SOA rrset (read only)".to_owned(),
                one(
                    RecordType::SOA,
                    "ns1.example.net. admin.example.net. 1 7200 3600 1209600 300",
                ),
                &read_only,
            ),
            (
                "a TLSA rrset (a type the client does not write)".to_owned(),
                one(RecordType::TLSA, &format!("3 1 1 {}", "ab".repeat(32))),
                &unsupported,
            ),
        ];
        for (what, value) in &odd_values {
            inputs.push((
                format!("a TXT value with {what}"),
                RrSet::new(
                    refused.clone(),
                    RecordType::TXT,
                    short,
                    [value.to_data().unwrap()],
                )
                .unwrap(),
                &invalid,
            ));
        }
        for (what, set, kinds) in &inputs {
            let mark = log.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                live_sent(mark)
            );
            note(
                matches!(&outcome, Err(e) if kinds.contains(&e.kind()))
                    && live_writes(item).is_empty(),
                format!("{what} was not refused by set_rrset before a write: {outcome:?}"),
            );
        }
        /// What a refused value operation is about, its name, value and TTL, and the errors
        /// that count as its refusal.
        type ValueInput<'a> = (String, DomainName, Txt, Option<RrsetTtl>, &'a [ErrorKind]);
        let mut values: Vec<ValueInput<'_>> = vec![
            (
                "a name outside the zone".to_owned(),
                outside.clone(),
                plain.clone(),
                None,
                &outside_zone,
            ),
            (
                format!("a TTL of {}", min - 1),
                refused.clone(),
                plain.clone(),
                below,
                &invalid,
            ),
            (
                format!("a TTL of {}", max + 1),
                refused.clone(),
                plain.clone(),
                above,
                &invalid,
            ),
            (
                "the provider's default TTL".to_owned(),
                refused.clone(),
                plain.clone(),
                provider_default,
                &invalid,
            ),
        ];
        for (what, value) in &odd_values {
            values.push((
                format!("a TXT value with {what}"),
                refused.clone(),
                value.clone(),
                None,
                &invalid,
            ));
        }
        for (what, name, value, ttl, kinds) in &values {
            let mark = log.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.add_txt_value(&zone, name, value, *ttl).await;
            eprintln!(
                "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                live_sent(mark)
            );
            note(
                matches!(&outcome, Err(e) if kinds.contains(&e.kind()))
                    && live_writes(item).is_empty(),
                format!("{what} was not refused by add_txt_value before a write: {outcome:?}"),
            );
        }
        let read = client.get_rrset(&zone, &refused, RecordType::TXT).await;
        note(
            matches!(read, Ok(None)) && live_writes(item).is_empty(),
            format!("after the refusals {refused} TXT reads {read:?}"),
        );
    }

    // 8. TXT value operations.
    let txt_name = owner("txt");
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
        .cloned()
    {
        let joined = txt(&format!("zw-live-{tag}-joined"));
        let mark = log.mark();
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
            live_sent(mark)
        );
        note(
            matches!(added, Ok(AddOutcome::Appended)) && live_writes(mark) == ["POST"],
            format!("a value added to the TXT set: {added:?}"),
        );
        let with_joined = RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            txt_set.ttl(),
            txt_set
                .records()
                .iter()
                .cloned()
                .chain([joined.to_data().unwrap()]),
        )
        .unwrap();
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        let holds = matches!(&read, Ok(Some(read)) if read == &with_joined);
        note(
            holds,
            "the TXT set does not hold its values and the added one with the TTL of the set"
                .to_owned(),
        );
        if holds {
            served!(&with_joined, true, "with the added value");
        } else {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the add failed");
        }
        let mark = log.mark();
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
            live_sent(mark)
        );
        note(
            matches!(removed, Ok(RemoveOutcome::Removed)) && live_writes(mark) == ["DELETE"],
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        let back = matches!(&read, Ok(Some(read)) if read == &txt_set);
        note(
            back,
            format!("after the removal the TXT set reads {read:?}"),
        );
        if back {
            served!(&txt_set, true, "after the value left");
        } else {
            common::live::not_asked(TEST, &txt_name, RecordType::TXT, "the removal failed");
        }
    }
    // One value added by two clients that share no lock: what does the API answer to a create
    // of a record that exists already?
    let race_name = owner("race");
    let race_value = txt(&format!("zw-live-{tag}-race"));
    let race_set = RrSet::new(
        race_name.clone(),
        RecordType::TXT,
        short,
        [race_value.to_data().unwrap()],
    )
    .unwrap();
    let mark = log.mark();
    let (a, b) = tokio::join!(
        common::live::settle_value(
            TEST,
            "racing add",
            &client,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || client.add_txt_value(&zone, &race_name, &race_value, short)
        ),
        common::live::settle_value(
            TEST,
            "racing add",
            &other,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || other.add_txt_value(&zone, &race_name, &race_value, short)
        ),
    );
    eprintln!(
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} and \
         {b:?}, sent {}",
        live_sent(mark)
    );
    let fine = |o: &Result<AddOutcome, Error>| match o {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::Conflict,
    };
    note(
        fine(&a) && fine(&b) && (a.is_ok() || b.is_ok()),
        format!("one value added by two clients at once: {a:?} and {b:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    eprintln!(
        "live: {TEST}: {race_name} TXT then reads {} record(s): {read:?}",
        read.as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |set| set.records().len())
    );
    let mark = log.mark();
    let removed = common::live::settle_value(
        TEST,
        "removal",
        &client,
        &zone,
        &race_name,
        &race_value,
        false,
        RemoveOutcome::RrsetDeleted,
        || client.remove_txt_value(&zone, &race_name, &race_value),
    )
    .await;
    let deletes = live_writes(mark);
    eprintln!(
        "live: {TEST}: the value removed from {race_name} TXT: {removed:?}, sent {}; the API held \
         {} record(s) with it",
        live_sent(mark),
        deletes.len()
    );
    note(
        matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
        format!("the value added by two clients was not removed: {removed:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    note(
        matches!(read, Ok(None)),
        format!("after the removal {race_name} TXT reads {read:?}"),
    );

    // 11, first part: the experiment's name is asked for before it exists, then it and a
    // wildcard next to it are created; they are observed during the wait of item 9.
    let [asked_first, wildcard] = &experiment;
    eprintln!(
        "live: {TEST}: experiment: {} A asked for before it exists",
        asked_first.name()
    );
    observe_if(
        dns,
        &zone,
        asked_first.name(),
        RecordType::A,
        Vec::new(),
        Duration::from_secs(10),
    )
    .await;
    let mut experiment_created = Vec::new();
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
        if note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experiment_created.push(set.clone());
        }
    }

    // 9. Deletes, and a read at once after each.
    let mut deleted: Vec<RrSet> = Vec::new();
    for set in &written {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = log.mark();
        let ok = if rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the records, both delete them,
            // and the slower one may be answered that a record is not there, which its read
            // confirms.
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
                live_sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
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
                live_sent(mark)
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
        if ok {
            deleted.push(set.clone());
        } else {
            common::live::not_asked(TEST, name, rtype, "its delete failed");
        }
    }
    // The value of the race was removed by item 8.
    deleted.push(race_set);
    // One wait for the absence of every set whose delete succeeded, the set without a TTL of
    // its own last, while the experiment's sets are observed (item 11).
    let lasting = owner("ttl-setting");
    let (slow, quick): (Vec<&RrSet>, Vec<&RrSet>) =
        deleted.iter().partition(|set| set.name() == &lasting);
    let absences = async {
        for set in quick.into_iter().chain(slow) {
            served!(set, false, "after its delete");
        }
    };
    let observations = async {
        for set in &experiment_created {
            eprintln!(
                "live: {TEST}: experiment: {} A at the name servers{}",
                set.name(),
                if set.name() == asked_first.name() {
                    ", asked for before it existed"
                } else {
                    ", never asked for, next to the name that was"
                }
            );
        }
        tokio::join!(
            async {
                if experiment_created
                    .iter()
                    .any(|s| s.name() == asked_first.name())
                {
                    observe_if(
                        dns,
                        &zone,
                        asked_first.name(),
                        RecordType::A,
                        asked_first.records().to_vec(),
                        propagation,
                    )
                    .await;
                }
            },
            async {
                if experiment_created
                    .iter()
                    .any(|s| s.name() == wildcard.name())
                {
                    observe_if(
                        dns,
                        &zone,
                        wildcard.name(),
                        RecordType::A,
                        wildcard.records().to_vec(),
                        propagation,
                    )
                    .await;
                }
            },
        );
    };
    tokio::join!(absences, observations);
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");

    // 11, last part: the experiment's sets are deleted; their removal is not waited for.
    for set in &experiment_created {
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
    eprintln!("live: {TEST}: {} requests in all", log.since(start).len());
    failed
}

/// Exercises every writable type and every assumption of the client
/// (`TESTING_PROVIDERS.md`, section 6), in the zone `ZONEWRIGHT_LIVE_DNSIMPLE_ZONE` under one
/// generated label `<ZONEWRIGHT_LIVE_DNSIMPLE_PREFIX>-<16 hex digits>` (the experiment under a
/// second one); it writes nothing at the zone itself. Every item prints what it met (`live:
/// assumptions: ...`), an item that does not hold is printed as `FAILED:` and the run goes on,
/// and the test fails at its end with the list.
///
/// Sets that a later item changes or deletes are written with the smallest TTL the client
/// accepts (60); the one set written without a TTL (the `ttl` of the settings, 120 when they
/// have none) is never changed and is asked for last after the deletes.
///
/// 1. The zone itself, read only: the connection check (`whoami`, the account, the zone), the
///    SOA (one canonical record: the documented listing has it as a system record) and the NS
///    rrset at the zone as `get_rrset` reads them; the NS rrset at the name servers as an
///    observation (`TESTING_PROVIDERS.md`, section 5, item 5).
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, MX, NS, SRV, TXT), each created with `Expect::Absent` by one `POST` per record,
///    read back equal and canonical with `get_rrset`, with the TTL asked for (the `ttl` of the
///    settings for the set without one), and `Unchanged` without a write when set again:
///    - names: the label itself (CAA), names below it, a wildcard (`*.wild`) and `_svc._tcp`
///      below it, all sent relative to the zone;
///    - sets of two members (A, AAAA, MX, NS, SRV) and of three (CAA, TXT);
///    - CNAME, MX, NS and SRV targets outside the zone, inside it (`host`, which has an A set)
///      and the zone itself, all sent without the trailing dot and read back as absolute names
///      (the assumption of `records.rs` that a host name in `content` is never relative to the
///      zone: a relative one would read back unequal);
///    - CAA with the tags `issue`, `issuewild` and `iodef` and the flags 0 and 128;
///    - TXT, the plain values the client writes (`txt_plain_only`): a plain one, one with `;`
///      and `=` inside, one of exactly 255 octets; read back equal whether the API answers
///      `content` quoted or not (the `Auto` read of `records.rs`);
///    - TTL: 60 on every set but one, written without a TTL.
///    Every read sends the `type` filter and compares names on the client's side; a read
///    succeeds only when `pagination.total_entries` counts the records under the filter (the
///    assumption of `api.rs`).
/// 3. `list_rrsets` holds every one of those sets under the same name and type with the same
///    records, the TTL for the sets written with a number, and nothing else under the label;
///    what it skipped and its requests are printed.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. The NS sets are delegations, which a name server answers
///    with a referral, so they are read through the API only (printed `NOT APPLICABLE`).
/// 5. Replacements without a TTL, which must keep the TTL of the set: an A, an AAAA, an NS and
///    a CAA set that each keep members and change one (the `POST` before the `DELETE`), a CNAME
///    target (one `PATCH` in place, with only `content`), an MX set in which one exchange changes
///    only its priority, an SRV set in which one target changes only its port, and a TXT set in
///    which one value changes. Each is read back and asked at the name servers (but the NS set).
/// 6. A change of the TTL alone, 60 to 120 and back, on a set of every writable type: one
///    `PATCH` per record with only `ttl`, which must leave the value and the priority as they
///    were; afterwards each is asked at the name servers (but the NS set).
/// 7. Refusals before any write, through `set_rrset` and `add_txt_value` where both apply:
///    a name outside the zone (`NameOutsideZone`, the client's error for that rule); a TTL of
///    59 and of 259201 and the provider's default (`InvalidInput`); TXT values with a space
///    inside, a double quote inside, double quotes at both ends, a backslash, text outside ASCII,
///    256 octets and no octet (`InvalidInput`); a null MX, an SRV "no service", an SRV with the
///    root as target and a port, a CNAME target with a backslash escape, a CAA value with
///    parameters, CAA flags 1 and the CAA tag `tbs` (`InvalidInput`); an SOA rrset, which the
///    client reads but does not write (`InvalidInput` or `UnsupportedRecordType`); a TLSA rrset
///    (`UnsupportedRecordType`). The request log shows no write since the item began (reads
///    are allowed), and the name the refusals are about holds no TXT set afterwards.
/// 8. TXT value operations: a plain value joins the TXT set the record level wrote with one
///    `POST`, takes the TTL of the set, is served with the others, and leaves with one `DELETE`;
///    the set is then as before and is asked at the name servers again. Then two clients of
///    different contexts add one value at one name at once, which shows what the API answers to
///    a create of a record that exists already (the client's sources document no such refusal):
///    both accepted, or one refused and reported as `Conflict`. A read prints how many records
///    the API holds, and the number of `DELETE` requests of the removal says the same.
/// 9. Deletes: the TXT set by two clients of different contexts at once (one of them may be
///    answered `404`, which the client confirms by a read), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing; then one wait for the absence
///    of every set whose delete succeeded, the value of item 8 included.
/// 10. The unobserved assumptions of `src/providers/dnsimple/` (the `grep` of
///     `TESTING_PROVIDERS.md`, section 2.1, item 4): a host name in `content` is never relative
///     to the zone (`records.rs`): checked by item 2; `total_entries` counts the records under
///     the request's filters (`api.rs`): checked by every read of items 2 to 9; the TTL range 60
///     to 259200 taken from the web record editor (`config.rs`, `meta.rs`): 60 is written on
///     every set here, 60 and 259200 are written by `live_dnsimple_probes`, and the API's answer
///     to a TTL outside the range is not covered (below).
/// 11. Last, an experiment that only prints and cannot fail the test, under the second label:
///     the name servers are asked for an A set at `asked-first` before it exists (up to 10 s);
///     then it and a wildcard next to it are created, and each is observed at the name servers
///     during the wait of item 9, for up to the propagation timeout (60 s), with the time every
///     server took printed. Both are deleted afterwards, and their removal is not waited for.
///     Only a refused create or delete fails the test there.
///
/// After two questions the name servers did not answer as expected within the wait, the
/// remaining questions are printed as not asked: each failed one waits for the whole
/// propagation timeout. Every write that ends with an error that may have been applied is
/// settled by a read (`common::live::settle_set`, `settle_delete`, `settle_value`). The items
/// are `assumptions_steps`, which `dnsimple_assumptions_steps_hold_against_the_mock` runs
/// against the mock in every test run.
///
/// Not applicable: the provider's default TTL, and a change from it to a number and back
/// (every record has a TTL of its own: `provider_default_ttl` is `Absent`; asking for it is a
/// refusal of item 7); the name servers for the NS sets below the label (a delegation is
/// answered with a referral); PTR, TLSA, SSHFP, HTTPS, SVCB, DNAME, ALIAS and ANAME sets (the
/// client does not write them; ALIAS is not a DNS type); the TXT classes with spaces, double
/// quotes, a backslash, text outside ASCII and more than 255 octets as written sets (the client
/// writes plain values only; they are refusals of item 7).
///
/// Not covered, because one ordinary account cannot show it or the client never sends it: the
/// API's answer to the inputs of item 7 (the client never sends them; probes P1 to P3); a
/// listing or a filtered read of more than one page (more than 100 records of a type; probe
/// P5); the rate limit (probe P6); records limited to some regions (the client never creates
/// one; regional records are a feature of some plans) and system records other than the SOA
/// and the apex NS set; a zone that is not active, a secondary zone, and a zone the token may
/// read but not write (a `404` to a write); the other kind of token than the one of the run
/// (an account token without `account_id`, or a user token with it), and an `account_id` that
/// is not the token's; an update or a delete of a record removed in between (`404`).
///
/// Expected duration (estimate, no run yet): about 350 requests and 55 questions to the name
/// servers; most waits take seconds, each failed one 60 s, and the experiment adds no wait of
/// its own: a few minutes in all. Everything it created is deleted afterwards by name and type,
/// also when an item failed; it leaves nothing behind by design and touches nothing else.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_dnsimple_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(LIVE);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(LIVE);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_DNSIMPLE_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_setting_ttl());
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

    // Cleanup: every name and type the test may have written at, all below its own labels.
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

/// The twin of `live_dnsimple_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers, on a zone with the system records of
/// the documented listing (an SOA and the apex NS set). Every item holds, and after the cleanup
/// no record is left under the labels.
#[tokio::test]
async fn dnsimple_assumptions_steps_hold_against_the_mock() {
    let mock = DnsimpleMock::start(Seed::standard()).await;
    mock.control().insert_zone_defaults("example.org");
    let settings = serde_json::json!({ "base_url": mock.base_url() }).to_string();
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Dnsimple,
                &settings,
                &SecretString::from(serde_json::json!({ "api_token": TOKEN }).to_string()),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    // The settings name no `ttl`: the client's default, 120.
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(120).unwrap());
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
    let labels = plan.labels();
    let left: Vec<_> = mock
        .control()
        .records()
        .into_iter()
        .filter(|r| {
            let owner = if r.name.is_empty() {
                r.zone.clone()
            } else {
                format!("{}.{}", r.name, r.zone)
            };
            labels.iter().any(|label| dn(&owner).is_within(label))
        })
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- The SOA and the apex NS records (design sections 3.6 and 3.7) -----------------------------

const NS_RECORDS: &str = "/v2/*/zones/*/ns_records";

/// The SOA system record of the documented listing, read with one listing of the records of type
/// SOA; `update_soa` is not offered (no write is documented), refused before any request.
#[tokio::test]
async fn dnsimple_get_soa() {
    let (mock, client) = setup().await;
    mock.control().insert_zone_defaults("example.org");
    mock.log().clear();
    let fields = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        fields,
        SoaFields {
            mname: Some(TargetName::parse("ns1.dnsimple-edge.test.").unwrap()),
            rname: Some(TargetName::parse("admin.dnsimple.test.").unwrap()),
            serial: Some(1_458_642_070),
            refresh: Some(86_400),
            retry: Some(7200),
            expire: Some(604_800),
            minimum: Some(300),
            ttl: Some(RrsetTtl::from_secs(3600).unwrap()),
        }
    );
    assert_eq!(mock.log().count(Some("GET"), RECORDS), 1);
    mock.log().clear();
    let update = SoaFields {
        minimum: Some(60),
        ..SoaFields::default()
    };
    let err = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Unsupported, "{err:?}");
    assert_eq!(err.unsupported_part(), None);
    assert!(mock.log().is_empty());
    // A zone without an SOA record in its listing.
    mock.control().reset();
    let err = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
}

/// The NS records at the apex under `Expect::Matches`: one `PUT …/ns_records` with every name
/// of the set, whatever the plan's creates and deletes; the record endpoints are never used for
/// them. A repeat is `Unchanged`; a TTL change is refused before any request, and so are `Any`,
/// `Absent` and a delete; a refusal of the endpoint (`412` without the name server sets feature)
/// is `Rejected` with the provider's message and nothing changed.
#[tokio::test]
async fn dnsimple_apex_ns_replace() {
    let (mock, client) = setup().await;
    mock.control().insert_zone_defaults("example.org");
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let wanted = rr(
        "example.org",
        RecordType::NS,
        None,
        &[
            "ns1.dnsimple-edge.test.",
            "ns2.dnsimple-edge.test.",
            "ns.other.example.net.",
        ],
    );
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(mock.log().count(Some("PUT"), NS_RECORDS), 1);
    assert_eq!(writes(&mock), 0);
    let put = mock.log().matching(Some("PUT"), NS_RECORDS).remove(0);
    assert_eq!(
        put.body_json().unwrap(),
        serde_json::json!({
            "ns_names": [
                "ns1.dnsimple-edge.test",
                "ns2.dnsimple-edge.test",
                "ns.other.example.net",
            ]
        })
    );
    assert_eq!(
        stored(&mock, "example.org", "NS"),
        [
            "ns.other.example.net",
            "ns1.dnsimple-edge.test",
            "ns2.dnsimple-edge.test",
        ]
    );
    let now = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(now.same_records(&wanted));
    mock.log().clear();
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&now))
            .await
            .unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(mock.log().count(Some("PUT"), NS_RECORDS), 0);

    // A TTL other than the records': refused after the read, before any write.
    let ttl = wanted
        .clone()
        .with_ttl(Some(RrsetTtl::from_secs(60).unwrap()));
    mock.log().clear();
    let err = client
        .set_rrset(&zone(), &ttl, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(mock.log().count(Some("PUT"), NS_RECORDS), 0);
    // A set of other names with a TTL of its own: every record a create, each with that TTL,
    // which the request cannot carry; refused after the read, before any write.
    let disjoint = rr(
        "example.org",
        RecordType::NS,
        Some(60),
        &["ns.a.example.net.", "ns.b.example.net."],
    );
    mock.log().clear();
    let err = client
        .set_rrset(&zone(), &disjoint, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(mock.log().count(Some("PUT"), NS_RECORDS), 0);
    assert_eq!(writes(&mock), 0);
    // `Any`, `Absent` and a delete: before any request.
    mock.log().clear();
    for expect in [Expect::Any, Expect::Absent] {
        let err = client.set_rrset(&zone(), &read, expect).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    }
    let err = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.log().is_empty());

    // The account lacks the name server sets feature: `412`, nothing changed.
    mock.control().set_ns_records_refusal(Some(412));
    let err = client
        .set_rrset(&zone(), &read, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(stored(&mock, "example.org", "NS").len(), 3);
    mock.control().set_ns_records_refusal(None);

    // An answer that lists other NS records than the names sent (the endpoint added to the set
    // instead of replacing it): `Protocol`, possibly applied.
    let added = serde_json::json!({"data": [
        {"type": "NS", "name": "", "content": "ns1.dnsimple-edge.test"},
        {"type": "NS", "name": "", "content": "ns2.dnsimple-edge.test"},
        {"type": "NS", "name": "", "content": "ns.other.example.net"},
        {"type": "NS", "name": "", "content": "ns.foreign.example.net"},
    ]});
    mock.faults()
        .push(Fault::on("PUT", NS_RECORDS).respond(200, added.to_string()));
    let err = client
        .set_rrset(&zone(), &read, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert!(err.maybe_applied(), "{err:?}");
    assert_eq!(stored(&mock, "example.org", "NS").len(), 3);
    assert_eq!(
        client
            .set_rrset(&zone(), &read, Expect::Matches(&now))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "example.org", "NS").len(), 4);
}

/// The apex steps of `tests/common/apex.rs` hold against the mock (`common::apex::twin`):
/// `get_soa` reads, every SOA field is refused (`update_soa` is not offered), the apex NS records
/// are widened and put back, and the restore of the live test puts back what a body that stopped
/// half-way changed.
#[tokio::test]
async fn dnsimple_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    mock.control().insert_zone_defaults("example.org");
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
    assert_eq!(
        stored(&mock, "example.org", "NS"),
        [
            "ns1.dnsimple-edge.test",
            "ns2.dnsimple-edge.test",
            "ns3.dnsimple-edge.test",
            "ns4.dnsimple-edge.test",
        ]
    );
}
