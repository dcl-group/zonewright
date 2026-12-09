//! Tests of the Route 53 client (`route53`) against its mock.
#![cfg(feature = "route53")]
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
use zonewright::providers::route53::{Route53, Route53Config, Route53Credentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DeleteOutcome, DomainName, Error, ErrorKind, Expect,
    Operation, OperationPart, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet,
    RrsetTtl, SetOutcome, SkipReason, Soa, SoaField, SoaFields, TargetName, Ttl, Txt,
};
use zonewright_mock::axum::http::{Method, StatusCode};
use zonewright_mock::axum::response::IntoResponse as _;
use zonewright_mock::echo::{EchoServer, Echoed, Render};
use zonewright_mock::route53::{
    Route53Mock, Seed, SeedZone, XMLNS, error_body, invalid_change_batch_body,
};
use zonewright_mock::{Fault, LoggedRequest};

use common::echo::{
    CANARY_KEY, CANARY_PASSWORD, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects,
};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The access key and the secret of the standard seed.
const ACCESS_KEY: &str = "AKIAZWTEST0000000001";
const SECRET: &str = "test-only-secret/key+0000000000000000000";

/// The public zone `example.org.` of the standard seed.
const ZID: &str = "ZEXAMPLE0000000001";

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";

/// Fault patterns of the mock's paths.
const ZONES: &str = "/2013-04-01/hostedzonesbyname";
const ZONE: &str = "/2013-04-01/hostedzone/*";
const RRSETS: &str = "/2013-04-01/hostedzone/*/rrset";
const CHANGE: &str = "/2013-04-01/hostedzone/*/rrset/";
const STATUS: &str = "/2013-04-01/change/*";

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

/// Settings pointed at `base_url`, polling at the floor of 250 ms.
fn settings_for(base_url: &str) -> Route53Config {
    let mut config = Route53Config::new(ACCESS_KEY.into());
    config.base_url = base_url.to_owned();
    config.change_poll_ms = 250;
    config
}

fn credentials(secret: &str, token: Option<&str>) -> Route53Credentials {
    let secret = SecretString::from(secret.to_owned());
    match token {
        None => Route53Credentials::new(secret),
        Some(token) => {
            Route53Credentials::with_session_token(secret, SecretString::from(token.to_owned()))
        }
    }
}

fn client_with(mock: &Route53Mock, secret: &str, token: Option<&str>, ctx: &Context) -> Route53 {
    Route53::new(
        settings_for(&mock.base_url()),
        credentials(secret, token),
        ctx,
    )
    .unwrap()
}

async fn setup() -> (Route53Mock, Route53) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (Route53Mock, Route53) {
    let secret = seed.secret_access_key.clone();
    let token = seed.session_token.clone();
    let mock = Route53Mock::start(seed).await;
    let client = client_with(&mock, &secret, token.as_deref(), &context());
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

/// Number of change batches the mock received, refused ones included.
fn writes(mock: &Route53Mock) -> usize {
    mock.log().count(Some("POST"), CHANGE)
}

/// Canonical data of `rtype`.
fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

/// An rrset of canonical data.
fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

/// DS, which has a canonical text of its own (`Ds`).
fn ds() -> RecordType {
    RecordType::DS
}
/// The record types without a canonical text of their own.
fn naptr() -> RecordType {
    RecordType::from_code(35)
}
fn spf() -> RecordType {
    RecordType::from_code(99)
}

/// A hook that adds a foreign value to the TXT rrset at [`NAME`] (or creates it) in zone
/// [`ZID`], as another writer would between the client's read and its write.
fn add_foreign(mock: &Route53Mock, value: &'static str) -> impl Fn() + Send + Sync + 'static {
    let control = mock.control().clone();
    move || {
        let current = control.rrset(NAME, "TXT");
        let ttl = current.as_ref().map_or(60, |r| r.ttl);
        let mut values: Vec<String> = current.map(|r| r.values).unwrap_or_default();
        values.push(format!("\"{value}\""));
        let values: Vec<&str> = values.iter().map(String::as_str).collect();
        control.insert_rrset(ZID, NAME, "TXT", ttl, &values);
    }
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

assert_not_impl!(Route53: std::fmt::Display, serde::Serialize);
assert_not_impl!(Route53Credentials: std::fmt::Display, serde::Serialize);

/// `check` and a write against an echo that quotes every request back, for every dialect: no
/// canary in any error, `ZoneCheck::detail` or `Debug`, and the write's error shows the
/// redaction. The secret access key is never sent; the session token travels in a header and
/// is echoed. One pass where every request is echoed, and passes where the listings answer
/// like the API so that the change batch itself (a create, and a delete plus create) reaches
/// the echo.
#[tokio::test]
async fn route53_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_PASSWORD, CANARY_TOKEN];
    for dialect in dialects() {
        for status in [400, 401, 403] {
            let label = format!("{} {:?} {status} api", dialect.name, dialect.spelling);
            echo.reset(dialect.echo(status));
            let client = echo_client(&echo, &ctx);
            echo_round(&label, &client, &secrets).await;
            assert!(echo.api_requests() > 0, "{label}: the API was not reached");
        }
        for status in [400, 403, 500] {
            for existing in [false, true] {
                let label = format!(
                    "{} {:?} {status} write existing={existing}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/2013-04-01/",
                    listings_then(dialect.render.clone(), existing),
                ));
                let client = echo_client(&echo, &ctx);
                echo_round(&label, &client, &secrets).await;
                assert_eq!(
                    echo.log().count(Some("POST"), CHANGE),
                    1,
                    "{label}: the change batch did not reach the echo"
                );
            }
        }
    }
}

/// The record-level requests against the same echoes: a listing, an rrset written whole (a
/// create, or a delete plus create over the existing set) and a delete. No canary in any error,
/// and each change batch reached the echo.
#[tokio::test]
async fn route53_secret_echo_record_level() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let secrets = [CANARY_PASSWORD, CANARY_TOKEN];
    for dialect in dialects() {
        for status in [400, 403, 500] {
            for existing in [false, true] {
                let label = format!(
                    "{} {:?} {status} record existing={existing}",
                    dialect.name, dialect.spelling
                );
                echo.reset(dialect.echo(status).render_under(
                    "/2013-04-01/",
                    listings_then(dialect.render.clone(), existing),
                ));
                let client = echo_client(&echo, &ctx);
                let mut texts = vec![format!("{client:?}")];
                match client.list_rrsets(&zone()).await {
                    Ok(listing) => texts.push(format!("{listing:?}")),
                    Err(e) => texts.push(format!("{e} | {e:?}")),
                }
                let set = rrset(NAME, RecordType::TXT, None, &["\"v1\""]);
                let e = client
                    .set_rrset(&zone(), &set, Expect::Any)
                    .await
                    .unwrap_err();
                let text = format!("{e} | {e:?}");
                assert!(text.contains(REDACTED), "{label}: {text}");
                texts.push(text);
                let mut batches = 1;
                if existing {
                    let e = client
                        .delete_rrset(&zone(), &name(), RecordType::TXT, Expect::Any)
                        .await
                        .unwrap_err();
                    let text = format!("{e} | {e:?}");
                    assert!(text.contains(REDACTED), "{label}: {text}");
                    texts.push(text);
                    batches = 2;
                }
                assert_eq!(
                    echo.log().count(Some("POST"), CHANGE),
                    batches,
                    "{label}: the change batches did not reach the echo"
                );
                for text in &texts {
                    assert_clean(&label, text, &secrets);
                }
            }
        }
    }
}

/// A renderer that answers the zone and rrset listings like the API (one public zone; no
/// rrset, or a TXT rrset with a foreign value) and every other request with `errors`.
fn listings_then(errors: Render, existing: bool) -> Render {
    Arc::new(move |e: &Echoed| {
        if e.method != Method::GET {
            return errors(e);
        }
        let body = if e.path.ends_with("/hostedzonesbyname") {
            format!(
                "<ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><HostedZones><HostedZone>\
                 <Id>/hostedzone/{ZID}</Id><Name>example.org.</Name><CallerReference>x\
                 </CallerReference><Config><PrivateZone>false</PrivateZone></Config>\
                 </HostedZone></HostedZones><IsTruncated>false</IsTruncated><MaxItems>100\
                 </MaxItems></ListHostedZonesByNameResponse>"
            )
        } else {
            let set = if existing {
                "<ResourceRecordSet><Name>_acme-challenge.example.org.</Name><Type>TXT</Type>\
                 <TTL>60</TTL><ResourceRecords><ResourceRecord><Value>\"foreign\"</Value>\
                 </ResourceRecord></ResourceRecords></ResourceRecordSet>"
            } else {
                ""
            };
            format!(
                "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>{set}\
                 </ResourceRecordSets><IsTruncated>false</IsTruncated><MaxItems>1</MaxItems>\
                 </ListResourceRecordSetsResponse>"
            )
        };
        (StatusCode::OK, body).into_response()
    })
}

fn echo_client(echo: &EchoServer, ctx: &Context) -> Route53 {
    Route53::new(
        settings_for(&echo.base_url()),
        credentials(CANARY_PASSWORD, Some(CANARY_TOKEN)),
        ctx,
    )
    .unwrap()
}

async fn echo_round(label: &str, client: &Route53, secrets: &[&str]) {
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
    for text in &texts {
        assert_clean(label, text, secrets);
    }
}

/// A `TRACE` capture over a success, repeated 401s, a 500 and a wrong secret (whose answer
/// repeats the canonical request with the session token): the transport's events are there,
/// and no canary is.
#[tokio::test(flavor = "current_thread")]
async fn route53_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.secret_access_key = CANARY_PASSWORD.into();
    seed.session_token = Some(CANARY_TOKEN.into());
    let mock = Route53Mock::start(seed).await;
    let client = client_with(&mock, CANARY_PASSWORD, Some(CANARY_TOKEN), &context());
    let mut texts = Vec::new();

    add(&client, "v1").await.unwrap();

    mock.faults()
        .push(Fault::on("GET", RRSETS).always().status(401));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));
    mock.faults().clear();

    mock.faults().push(Fault::on("POST", CHANGE).status(500));
    let e = add(&client, "v2").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = client_with(&mock, CANARY_KEY, Some(CANARY_TOKEN), &context());
    let e = wrong.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?} | {client:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    texts.push(capture.text());
    let secrets = [CANARY_PASSWORD, CANARY_KEY, CANARY_TOKEN];
    for text in &texts {
        assert_clean("route53 logs and errors", text, &secrets);
    }
}

/// A signature refused with the canonical request in its message: the error names the code and
/// the first sentence only, never the canonical request, the string to sign or the token. A
/// provider that quotes the secret and the token in any error is scrubbed.
#[tokio::test]
async fn route53_auth_error_does_not_leak_canonical_string_or_token() {
    let mut seed = Seed::standard();
    seed.session_token = Some("sts-token-canary-0001".into());
    let mock = Route53Mock::start(seed).await;
    let bad = client_with(
        &mock,
        "wrong-canary-1",
        Some("sts-token-canary-0001"),
        &context(),
    );
    let e = add(&bad, "A").await.unwrap_err();
    let text = format!("{e} | {e:?} | {bad:?}");
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(text.contains("SignatureDoesNotMatch"), "{text}");
    for canary in [
        "sts-token-canary",
        "wrong-canary-1",
        "Canonical String",
        "String-to-Sign",
        "x-amz-security-token",
    ] {
        assert!(!text.contains(canary), "{canary} leaked: {text}");
    }

    let client = client_with(&mock, SECRET, Some("sts-token-canary-0001"), &context());
    for (status, code) in [
        (403, "AccessDenied"),
        (400, "InvalidInput"),
        (500, "InternalFailure"),
        (403, "InvalidClientTokenId"),
        (401, "NotAuthorized"),
    ] {
        mock.faults().push(Fault::on("GET", ZONES).times(3).respond(
            status,
            error_body(
                code,
                &format!("token sts-token-canary-0001 secret {SECRET}"),
            ),
        ));
        let e = client.check(&[zone()]).await.unwrap_err();
        let text = format!("{e} | {e:?} | {client:?}");
        assert!(
            !text.contains("sts-token-canary") && !text.contains("test-only-secret"),
            "{code}: {text}"
        );
        assert!(text.contains(code), "{code}: {text}");
        mock.faults().clear();
    }
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely
/// ends with the zone's text, the zone's text inside another name, and a sibling zone.
#[tokio::test]
async fn route53_name_outside_zone_sends_nothing() {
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

/// `Created`, `Appended` for a second value, then `AlreadyPresent` without a write.
#[tokio::test]
async fn route53_add_is_idempotent() {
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
/// leaves the foreign values (one of them spelled with an escape) and the TTL exactly as they
/// were. A single foreign value is never a reason to delete the rrset.
#[tokio::test]
async fn route53_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // `\101` is an octal escape ("A") in the API's TXT syntax: the second value is "oursA".
    control.insert_rrset(ZID, NAME, "TXT", 600, &["\"foreign\"", "\"ours\\101\""]);
    let original = control.rrset(NAME, "TXT").unwrap();

    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    let during = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(during.ttl, 600);
    assert_eq!(during.values, ["\"foreign\"", "\"ours\\101\"", "\"ours\""]);
    // A value that only decodes wrongly as ours ("oursA" read with decimal escapes would be
    // "ourse") is never taken for ours.
    assert_eq!(add(&client, "ourse").await.unwrap(), AddOutcome::Appended);
    assert_eq!(
        remove(&client, "ourse").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    let after = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(after, original);

    // A single foreign value: nothing is deleted.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset(ZID, other, "TXT", 60, &["\"foreign\""]);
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

/// The TXT value operations read a record as `get_rrset` does: the documented octal escapes are
/// decoded, and quoted strings with nothing between them are joined. A value is found and
/// removed in the spelling another writer used, and the other values stay.
#[tokio::test]
async fn route53_txt_values_read_records_as_get_rrset_does() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        ZID,
        NAME,
        "TXT",
        600,
        &["\"foreign\"", "\"ours\\101\"", "\"tw\"\"o\""],
    );
    let read = client
        .get_rrset(&zone(), &name(), RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    for value in ["oursA", "two"] {
        assert!(
            read.records().contains(&txt(value).to_data().unwrap()),
            "{value}: {read:?}"
        );
        assert_eq!(
            add(&client, value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{value}"
        );
    }
    assert_eq!(writes(&mock), 0);
    assert_eq!(
        remove(&client, "oursA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        remove(&client, "two").await.unwrap(),
        RemoveOutcome::Removed
    );
    let after = control.rrset(NAME, "TXT").unwrap();
    assert_eq!(after.ttl, 600);
    assert_eq!(after.values, ["\"foreign\""]);
}

/// The last value is removed by a batch that deletes the rrset exactly as read (TTL and value)
/// and creates nothing.
#[tokio::test]
async fn route53_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    let last = mock.control().batches().pop().unwrap();
    assert!(
        last.contains("<Action>DELETE</Action>")
            && !last.contains("CREATE")
            && last.contains("<TTL>60</TTL>")
            && last.contains("&quot;AAA&quot;"),
        "{last}"
    );
}

#[tokio::test]
async fn route53_remove_is_idempotent() {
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

/// Two clients sharing a `Context` add to one name at once, the first write delayed: both values
/// end up in the rrset, without a refused batch.
#[tokio::test]
async fn route53_concurrent_adds_are_serialized() {
    let mock = Route53Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, SECRET, None, &ctx);
    let b = client_with(&mock, SECRET, None, &ctx);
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
    assert_eq!(writes(&mock), 2, "no batch was refused");
}

/// A foreign change between the read and the write is never lost: the batch's `DELETE` of the
/// old set no longer matches, Route 53 refuses the whole batch, and the client reads again and
/// repeats once. A second refusal is `Conflict`. A refusal while the rrset is unchanged is the
/// provider's refusal and is not repeated.
#[tokio::test]
async fn route53_concurrent_change_is_conflict() {
    // Append: a foreign value arrives before the first batch; the repeat keeps it.
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("POST", CHANGE).run(add_foreign(&mock, "foreign")));
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().txt_values(NAME), ["AAA", "foreign", "BBB"]);
    assert_eq!(writes(&mock), 3);

    // Remove: likewise.
    mock.faults()
        .push(Fault::on("POST", CHANGE).run(add_foreign(&mock, "second")));
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        mock.control().txt_values(NAME),
        ["foreign", "BBB", "second"]
    );

    // Create: someone creates the rrset after our read; our CREATE is refused.
    let other = "_acme-challenge.www.example.org";
    let control = mock.control().clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        control.insert_rrset(ZID, other, "TXT", 300, &["\"theirs\""]);
    }));
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(other), &txt("ours"), None)
            .await
            .unwrap(),
        AddOutcome::Appended
    );
    assert_eq!(mock.control().txt_values(other), ["theirs", "ours"]);
    assert_eq!(mock.control().rrset(other, "TXT").unwrap().ttl, 300);

    // Two refusals in a row: `Conflict`, retryable, and the foreign values are there.
    let before = writes(&mock);
    mock.faults().push(
        Fault::on("POST", CHANGE)
            .times(2)
            .run(add_foreign(&mock, "again")),
    );
    let e = add(&client, "CCC").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(writes(&mock), before + 2);
    assert_eq!(
        mock.control().txt_values(NAME),
        ["foreign", "BBB", "second", "again", "again"]
    );

    // A refusal for another reason: the rrset is unchanged, so it is the error, sent once.
    let before = writes(&mock);
    mock.faults().push(Fault::on("POST", CHANGE).respond(
        400,
        invalid_change_batch_body(&["Invalid Resource Record: something else"]),
    ));
    let e = add(&client, "CCC").await.unwrap_err();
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
    assert!(e.to_string().contains("something else"), "{e}");
    assert_eq!(writes(&mock), before + 1);
}

/// The zone is deleted and created again under a new ID while the client has the old one
/// cached. A read with the stale ID is answered 404, the zone is looked up again and the read
/// repeated: a removal never reports `NotPresent` for a value that is there. A batch that meets
/// the stale ID writes nothing; the client looks the zone up again and repeats once.
#[tokio::test]
async fn route53_stale_zone_id() {
    let (mock, client) = setup().await;
    let control = mock.control();
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    let lookups = || mock.log().count(Some("GET"), ZONES);
    assert_eq!(lookups(), 1);

    control.recreate_zone("example.org");
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(lookups(), 2);
    control.recreate_zone("example.org");
    assert_eq!(add(&client, "v3").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["v2", "v3"]);

    // The zone is recreated between the read and the write.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.recreate_zone("example.org");
    }));
    assert_eq!(add(&client, "v4").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt_values(NAME), ["v2", "v3", "v4"]);

    // ... and between the read and the last delete: the rrset is still there under the new
    // zone, so the removal is repeated rather than reported done.
    remove(&client, "v2").await.unwrap();
    remove(&client, "v3").await.unwrap();
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.recreate_zone("example.org");
    }));
    assert_eq!(
        remove(&client, "v4").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.rrset(NAME, "TXT").is_none());
}

/// A change batch is sent once whatever happens: a 5xx, a rate limit (429 or Route 53's 400
/// `Throttling` and `PriorRequestNotComplete`) and a 401 are the operation's error, and the
/// repeat starts with a read.
#[tokio::test]
async fn route53_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let cases: [(Fault, ErrorKind); 5] = [
        (Fault::on("POST", CHANGE).status(502), ErrorKind::Transient),
        (Fault::on("POST", CHANGE).rate_limited("1"), ErrorKind::RateLimited),
        (Fault::on("POST", CHANGE).status(401), ErrorKind::Auth),
        (
            Fault::on("POST", CHANGE).respond(400, error_body("Throttling", "Rate exceeded")),
            ErrorKind::RateLimited,
        ),
        (
            Fault::on("POST", CHANGE).respond(
                400,
                error_body(
                    "PriorRequestNotComplete",
                    "The request was rejected because Route 53 was still processing a prior request.",
                ),
            ),
            ErrorKind::RateLimited,
        ),
    ];
    // Create, append and delete batches alike.
    for (fault, kind) in cases {
        for existing in [0usize, 1, 2] {
            mock.control().delete_rrset(NAME, "TXT");
            let values: Vec<&str> = ["\"AAA\"", "\"BBB\""][..existing].to_vec();
            if !values.is_empty() {
                mock.control().insert_rrset(ZID, NAME, "TXT", 60, &values);
            }
            mock.faults().push(fault.clone());
            let before = writes(&mock);
            let e = if existing == 1 {
                remove(&client, "AAA").await.unwrap_err()
            } else {
                add(&client, "CCC").await.unwrap_err()
            };
            assert_eq!(e.kind(), kind, "{existing}: {e:?}");
            assert_eq!(writes(&mock), before + 1, "{existing}: {kind:?}");
        }
    }
    mock.control().delete_rrset(NAME, "TXT");
    assert_eq!(add(&client, "CCC").await.unwrap(), AddOutcome::Created);
}

/// Every operation is offered; a record type outside the record-level list is
/// `UnsupportedRecordType`, a query type `InvalidInput`, and nothing is sent.
#[tokio::test]
async fn route53_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let caps = ProviderId::Route53.meta().capabilities;
    for op in [
        Operation::Check,
        Operation::ListZones,
        Operation::ListRrsets,
        Operation::GetRrset,
        Operation::SetRrset,
        Operation::DeleteRrset,
        Operation::AddTxtValue,
        Operation::RemoveTxtValue,
    ] {
        assert!(caps.supports(op), "{op}");
    }
    for rtype in ["DNAME", "ALIAS", "LOC", "TYPE65534"] {
        let rtype: RecordType = rtype.parse().unwrap();
        let set = RrSet::new(
            name(),
            rtype,
            None,
            [RecordData::parse(rtype, "\\# 1 00")
                .unwrap_or_else(|_| RecordData::parse(rtype, "target.example.net.").unwrap())],
        )
        .unwrap();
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
    let any: RecordType = "ANY".parse().unwrap();
    let e = client.get_rrset(&zone(), &name(), any).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
}

/// A zone listing that says it is truncated without naming the next page, or that lacks its
/// list, is an error, never a shorter result.
#[tokio::test]
async fn route53_truncated_listing_is_protocol() {
    let (mock, client) = setup().await;
    let zone_xml = format!(
        "<HostedZone><Id>/hostedzone/{ZID}</Id><Name>example.org.</Name>\
         <Config><PrivateZone>false</PrivateZone></Config></HostedZone>"
    );
    for body in [
        format!(
            "<ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><HostedZones>{zone_xml}\
             </HostedZones><IsTruncated>true</IsTruncated></ListHostedZonesByNameResponse>"
        ),
        format!(
            "<ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><IsTruncated>false</IsTruncated>\
             </ListHostedZonesByNameResponse>"
        ),
        format!(
            "<ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><HostedZones>{zone_xml}\
             </HostedZones></ListHostedZonesByNameResponse>"
        ),
    ] {
        mock.faults()
            .push(Fault::on("GET", ZONES).respond(200, body.clone()));
        let e = client.list_zones().await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    // An rrset listing without its list is not "no rrset": nothing is written after it.
    mock.faults().push(Fault::on("GET", RRSETS).respond(
        200,
        format!("<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"/>"),
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

// ---- TXT records and rrsets --------------------------------------------------------------------

/// Two values in one rrset, then removed one by one; the second batch deletes the old set
/// before it creates the merged one, and the existing TTL is kept.
#[tokio::test]
async fn route53_merge_two_values_and_delete_last_with_exact_ttl() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "BBB").await.unwrap(), AddOutcome::Appended);
    let rrset = mock.control().rrset(NAME, "TXT").unwrap();
    assert_eq!(rrset.values, ["\"AAA\"", "\"BBB\""]);
    assert_eq!(rrset.ttl, 60);
    assert!(
        mock.log().count(Some("GET"), STATUS) >= 2,
        "the change was polled"
    );
    let batch = &mock.control().batches()[1];
    let delete = batch.find("<Action>DELETE</Action>").unwrap();
    let create = batch.find("<Action>CREATE</Action>").unwrap();
    assert!(delete < create, "{batch}");

    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(mock.control().txt_values(NAME), ["BBB"]);
    assert_eq!(
        remove(&client, "BBB").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TXT").is_none());
}

/// The first value creates the rrset with the configured TTL, or the caller's; an existing
/// rrset keeps its TTL; the caller's TTL may be anything the API accepts, beyond the range of
/// the `ttl` setting.
#[tokio::test]
async fn route53_add_creates_rrset_with_the_ttl() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    let rrset = mock.control().rrset(NAME, "TXT").unwrap();
    assert_eq!((rrset.ttl, rrset.zone_id.as_str()), (60, ZID));
    let other = dn("_acme-challenge.www.example.org");
    let ttl = |s| Some(zonewright::RrsetTtl::from_secs(s).unwrap());
    client
        .add_txt_value(&zone(), &other, &txt("BBB"), ttl(300))
        .await
        .unwrap();
    client
        .add_txt_value(&zone(), &other, &txt("CCC"), ttl(900))
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .rrset("_acme-challenge.www.example.org", "TXT")
            .unwrap()
            .ttl,
        300
    );
    let deep = dn("_acme-challenge.deep.example.org");
    client
        .add_txt_value(&zone(), &deep, &txt("DDD"), ttl(172_800))
        .await
        .unwrap();
    assert_eq!(
        mock.control()
            .rrset("_acme-challenge.deep.example.org", "TXT")
            .unwrap()
            .ttl,
        172_800
    );
}

/// The listing starts at the requested name and returns the next rrset in sort order when
/// there is none: that neighbor is not ours and is left alone.
#[tokio::test]
async fn route53_listing_next_rrset_is_not_ours() {
    // The next rrset in sort order is a TXT rrset of another name ...
    let (mock, client) = setup().await;
    let neighbor = "_acme-challenge.xyz.example.org";
    mock.control()
        .insert_rrset(ZID, neighbor, "TXT", 300, &["\"AAA\""]);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().txt_values(neighbor), ["AAA"]);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.control().txt_values(neighbor), ["AAA"]);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(mock.control().txt_values(neighbor), ["AAA"]);

    // ... or an rrset of another type at the same name.
    mock.control()
        .insert_rrset(ZID, NAME, "TYPE65534", 300, &["\\# 0"]);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().rrset(NAME, "TYPE65534").is_some());
}

/// Records of another type at the same name are never touched.
#[tokio::test]
async fn route53_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZID, NAME, "A", 300, &["192.0.2.1"]);
    control.insert_rrset(ZID, NAME, "SPF", 300, &["\"v=spf1 -all\""]);
    let a = control.rrset(NAME, "A").unwrap();
    let spf = control.rrset(NAME, "SPF").unwrap();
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
    assert_eq!(control.rrset(NAME, "A").unwrap(), a);
    assert_eq!(control.rrset(NAME, "SPF").unwrap(), spf);
    assert!(control.rrset(NAME, "TXT").is_none());
}

/// The TXT dialect: quoted character-strings are joined, and a value the client does not
/// decode is a foreign value written back unchanged.
#[tokio::test]
async fn route53_txt_dialect() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(
        ZID,
        NAME,
        "TXT",
        60,
        &["\"part1\" \"part2\"", "\"ex\\344mple\""],
    );
    assert_eq!(
        add(&client, "part1part2").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "part1part2").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        control.rrset(NAME, "TXT").unwrap().values,
        ["\"ex\\344mple\""]
    );
    // The value is written quoted.
    add(&client, "AAA").await.unwrap();
    assert_eq!(
        control.rrset(NAME, "TXT").unwrap().values,
        ["\"ex\\344mple\"", "\"AAA\""]
    );

    // A foreign value that decodes but is not in canonical form (two character-strings, extra
    // spaces) is written back exactly as read, never re-encoded, across adds and removes.
    let other = "_acme-challenge.www.example.org";
    control.insert_rrset(ZID, other, "TXT", 60, &["\"a\"   \"b\""]);
    let other_name = dn(other);
    client
        .add_txt_value(&zone(), &other_name, &txt("ours"), None)
        .await
        .unwrap();
    assert_eq!(
        control.rrset(other, "TXT").unwrap().values,
        ["\"a\"   \"b\"", "\"ours\""]
    );
    client
        .remove_txt_value(&zone(), &other_name, &txt("ours"))
        .await
        .unwrap();
    assert_eq!(
        control.rrset(other, "TXT").unwrap().values,
        ["\"a\"   \"b\""]
    );
    // It is the value "ab".
    assert_eq!(
        client
            .add_txt_value(&zone(), &other_name, &txt("ab"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
}

/// An rrset with a routing policy is not plain records: a value operation that meets one is
/// refused and writes nothing (design section 3.4).
#[tokio::test]
async fn route53_routing_policy_set_is_refused() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZID, NAME, "TXT", 60, &["\"weighted\""]);
    mock.control().set_set_identifier(NAME, "TXT", "primary");
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    let e = remove(&client, "weighted").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// A plain-looking TXT set followed by a second set of the same name and type is not plain
/// records either: the TXT read asks for two items, as the record read does, and a value
/// operation that meets such a name is refused and writes nothing (design section 3.4).
#[tokio::test]
async fn route53_second_set_of_the_name_and_type_is_refused() {
    let (mock, client) = setup().await;
    mock.control()
        .insert_rrset(ZID, NAME, "TXT", 60, &["\"plain\""]);
    mock.control().insert_policy_set(
        ZID,
        NAME,
        "TXT",
        Some("second"),
        "<Weight>10</Weight>",
        60,
        &["\"weighted\""],
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert!(
        matches!(&e, Error::Rejected { detail, .. } if detail.as_str().contains("shares its name and type")),
        "{e:?}"
    );
    assert_eq!(e.provider_code(), None);
    let e = remove(&client, "plain").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert!(
        matches!(&e, Error::Rejected { detail, .. } if detail.as_str().contains("shares its name and type")),
        "{e:?}"
    );
    assert_eq!(writes(&mock), 0);
}

/// An rrset holds at most 400 records: the 401st value is refused before the write.
#[tokio::test]
async fn route53_rrset_record_limit() {
    let (mock, client) = setup().await;
    let values: Vec<String> = (0..400).map(|i| format!("\"v{i}\"")).collect();
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    mock.control().insert_rrset(ZID, NAME, "TXT", 60, &values);
    let e = add(&client, "one-too-many").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert_eq!(writes(&mock), 0);
    assert_eq!(remove(&client, "v7").await.unwrap(), RemoveOutcome::Removed);
}

/// The change is polled until `INSYNC`; a poll that is refused is `Transient` (the write was
/// accepted, its outcome is unknown); a change that stays `PENDING` keeps the add waiting through look
/// after look, with the batch sent once. That the looks are bounded, and that the add then ends
/// with `Transient`, is the unit test `a_change_that_stays_pending_is_transient_after_the_last_look`
/// in `src/providers/route53/api.rs` with a lowered bound: the production bound of 60 looks at
/// the 250 ms floor takes 15 seconds.
#[tokio::test]
async fn route53_change_is_polled_until_insync() {
    let (mock, client) = setup().await;
    mock.control().set_pending_polls(2);
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), STATUS), 3);

    mock.control().set_pending_polls(0);
    mock.faults().push(Fault::on("GET", STATUS).respond(
        404,
        error_body(
            "NoSuchChange",
            "A change with the specified change ID does not exist.",
        ),
    ));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    // The batch was applied; the repeat finds the value.
    assert_eq!(
        add(&client, "BBB").await.unwrap(),
        AddOutcome::AlreadyPresent
    );

    mock.faults()
        .push(Fault::on("GET", STATUS).always().respond(
            200,
            format!(
                "<GetChangeResponse xmlns=\"{XMLNS}\"><ChangeInfo><Id>C1</Id>\
                 <Status>PENDING</Status></ChangeInfo></GetChangeResponse>"
            ),
        ));
    let before = mock.log().count(Some("GET"), STATUS);
    let writes_before = writes(&mock);
    let polled = async {
        let deadline = Instant::now() + Duration::from_secs(10);
        while mock.log().count(Some("GET"), STATUS) < before + 3 {
            assert!(Instant::now() < deadline, "the client stopped polling");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::select! {
        outcome = add(&client, "CCC") => {
            panic!("the add ended while its change was pending: {outcome:?}")
        }
        () = polled => {}
    }
    assert_eq!(writes(&mock), writes_before + 1);
}

/// The request: signed with SigV4 (host, x-amz-date and the session token signed), the change
/// batch in the documented document, names absolute.
#[tokio::test]
async fn route53_request_shape() {
    let mut seed = Seed::standard();
    seed.session_token = Some("sts-token-for-test".into());
    let (mock, client) = setup_with(seed).await;
    add(&client, "AAA").await.unwrap();
    let post = mock.log().matching(Some("POST"), CHANGE).pop().unwrap();
    let auth = post.header("authorization").unwrap();
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/")),
        "{auth}"
    );
    assert!(auth.contains("/us-east-1/route53/aws4_request"), "{auth}");
    assert!(
        auth.contains("SignedHeaders=host;x-amz-date;x-amz-security-token,"),
        "{auth}"
    );
    assert_eq!(
        post.header("x-amz-security-token"),
        Some("sts-token-for-test")
    );
    assert_eq!(post.header("x-amz-date").unwrap().len(), 16);
    let body = post.body_str();
    let doc = roxmltree_free_check(&body);
    assert!(doc, "{body}");
    assert!(
        body.contains(&format!(
            "<ChangeResourceRecordSetsRequest xmlns=\"{XMLNS}\">"
        )),
        "{body}"
    );
    assert!(
        body.contains(
            "<Change><Action>CREATE</Action><ResourceRecordSet>\
             <Name>_acme-challenge.example.org.</Name><Type>TXT</Type><TTL>60</TTL>\
             <ResourceRecords><ResourceRecord><Value>&quot;AAA&quot;</Value></ResourceRecord>\
             </ResourceRecords></ResourceRecordSet></Change>"
        ),
        "{body}"
    );
    let read = mock.log().matching(Some("GET"), RRSETS).pop().unwrap();
    assert_eq!(
        read.query.as_deref(),
        Some(format!("maxitems=2&name={NAME}.&type=TXT").as_str())
    );
    let lookup = mock.log().matching(Some("GET"), ZONES).pop().unwrap();
    assert_eq!(
        lookup.query.as_deref(),
        Some("dnsname=example.org&maxitems=100")
    );
}

/// The body is a complete XML document with the declaration.
fn roxmltree_free_check(body: &str) -> bool {
    body.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>")
        && body.ends_with("</ChangeResourceRecordSetsRequest>")
}

// ---- Zones -------------------------------------------------------------------------------------

/// The private zone of the same name is skipped; a missing zone is `ZoneNotFound`; two public
/// zones with the name are `Config` unless `hosted_zone_id` selects one; `hosted_zone_id` of
/// another name does not affect the lookup of this one.
#[tokio::test]
async fn route53_zones_public_exact_ambiguous_and_override() {
    let (mock, client) = setup().await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().rrset(NAME, "TXT").unwrap().zone_id, ZID);
    let e = client
        .add_txt_value(
            &dn("missing.test"),
            &dn("_acme-challenge.missing.test"),
            &txt("A"),
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(e, Error::ZoneNotFound { .. }), "{e:?}");
    let report = client
        .check(&[zone(), dn("example.net"), dn("missing.test")])
        .await
        .unwrap();
    let found: Vec<bool> = report.zones.iter().map(|z| z.found).collect();
    assert_eq!(found, [true, true, false]);

    let mut seed = Seed::standard();
    seed.zones
        .push(SeedZone::new("ZEXAMPLE0000000002", "example.org.", false));
    let (mock2, client2) = setup_with(seed).await;
    let e = add(&client2, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert!(e.to_string().contains("hosted_zone_id"), "{e}");
    let report = client2.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("hosted_zone_id")
    );

    let mut config = settings_for(&mock2.base_url());
    config.hosted_zone_id = Some("/hostedzone/ZEXAMPLE0000000002".into());
    let chosen = Route53::new(config.clone(), credentials(SECRET, None), &context()).unwrap();
    add(&chosen, "A").await.unwrap();
    assert_eq!(
        mock2.control().rrset(NAME, "TXT").unwrap().zone_id,
        "ZEXAMPLE0000000002"
    );
    chosen
        .add_txt_value(
            &dn("example.net"),
            &dn("_acme-challenge.example.net"),
            &txt("B"),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        mock2
            .control()
            .rrset("_acme-challenge.example.net", "TXT")
            .unwrap()
            .zone_id,
        "ZOTHER000000000001"
    );

    // A configured ID of a private zone, or of no zone, is a configuration error.
    for id in ["ZPRIVATE0000000001", "ZNOSUCHZONE0000001"] {
        config.hosted_zone_id = Some(id.into());
        let wrong = Route53::new(config.clone(), credentials(SECRET, None), &context()).unwrap();
        let e = add(&wrong, "A").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{id}: {e:?}");
        assert!(!wrong.check(&[zone()]).await.unwrap().zones[0].found);
    }
}

/// The zone is found on a later page of the listing.
#[tokio::test]
async fn route53_zone_lookup_reads_every_page() {
    let mut seed = Seed::standard();
    // Zones that sort before "example.org." with the labels reversed ("org.example.").
    seed.zones = (0..150)
        .map(|i| SeedZone::new(&format!("ZA{i:016}"), "example.org.", true))
        .chain(std::iter::once(SeedZone::new(ZID, "example.org.", false)))
        .collect();
    let (mock, client) = setup_with(seed).await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    assert_eq!(mock.control().rrset(NAME, "TXT").unwrap().zone_id, ZID);
}

/// `list_zones` reads every page and returns the public zones; with `hosted_zone_id`, that zone
/// only.
#[tokio::test]
async fn route53_list_zones_public_only() {
    let mut seed = Seed::standard();
    for i in 0..120 {
        seed.zones.push(SeedZone::new(
            &format!("ZMANY{i:011}"),
            &format!("z{i:03}.example.test."),
            false,
        ));
    }
    seed.zones
        .push(SeedZone::new("ZPRIVATEONLY000001", "private.test.", true));
    let (mock, client) = setup_with(seed).await;
    let zones: Vec<DomainName> = client
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones.len(), 122);
    assert!(zones.contains(&zone()) && zones.contains(&dn("example.net")));
    assert!(!zones.contains(&dn("private.test")));
    assert!(zones.windows(2).all(|w| w[0] < w[1]), "sorted");
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);
    // The IDs were cached.
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONES), 2);

    let mut config = settings_for(&mock.base_url());
    config.hosted_zone_id = Some("ZOTHER000000000001".into());
    let one = Route53::new(config, credentials(SECRET, None), &context()).unwrap();
    let zones: Vec<DomainName> = one
        .list_zones()
        .await
        .unwrap()
        .into_iter()
        .map(|z| z.name)
        .collect();
    assert_eq!(zones, [dn("example.net")]);
}

/// `list_zones` counts a hosted zone that the listing repeats as one zone and caches its
/// identifier; a name that a second public zone now carries loses the identifier cached for it,
/// so the operation after it is `Config` and writes nothing, where it would have gone on with
/// the identifier cached before (design section 3.8).
#[tokio::test]
async fn route53_list_zones_counts_repeats_once_and_forgets_ambiguous_names() {
    let (mock, client) = setup().await;
    let entry = format!(
        "<HostedZone><Id>/hostedzone/{ZID}</Id><Name>example.org.</Name>\
         <CallerReference>mock</CallerReference><Config><PrivateZone>false</PrivateZone>\
         </Config><ResourceRecordSetCount>2</ResourceRecordSetCount></HostedZone>"
    );
    let body = format!(
        "<?xml version=\"1.0\"?>\n<ListHostedZonesByNameResponse \
         xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><HostedZones>{entry}{entry}\
         </HostedZones><IsTruncated>false</IsTruncated><MaxItems>100</MaxItems>\
         </ListHostedZonesByNameResponse>"
    );
    mock.faults()
        .push(Fault::on("GET", ZONES).respond(200, body));
    assert_eq!(
        client
            .list_zones()
            .await
            .unwrap()
            .into_iter()
            .map(|z| z.name)
            .collect::<Vec<_>>(),
        [zone()]
    );
    let lookups = mock.log().count(Some("GET"), ZONES);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.log().count(Some("GET"), ZONES), lookups);
    let written = writes(&mock);

    mock.control()
        .insert_zone("ZEXAMPLE0000000002", "example.org.", false);
    assert_eq!(client.list_zones().await.unwrap().len(), 2);
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
    assert_eq!(writes(&mock), written);
}

/// `check` makes a signed request on every call and looks zones up afresh every time.
#[tokio::test]
async fn route53_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    for calls in 1..=2 {
        let report = client.check(&[]).await.unwrap();
        assert!(report.credentials_verified);
        assert!(report.zones.is_empty());
        assert_eq!(mock.log().count(Some("GET"), ZONES), calls);
    }
    let last = mock.log().last().unwrap();
    assert!(last.header("authorization").is_some());
    assert_eq!(last.query.as_deref(), Some("maxitems=1"));
    for calls in 3..=4 {
        let report = client.check(&[zone()]).await.unwrap();
        assert!(report.credentials_verified);
        assert!(report.zones[0].found);
        assert_eq!(mock.log().count(Some("GET"), ZONES), calls);
    }
    // A wrong secret fails the check, with or without zones.
    let wrong = client_with(&mock, "wrong-secret", None, &context());
    assert_eq!(wrong.check(&[]).await.unwrap_err().kind(), ErrorKind::Auth);
    assert_eq!(
        wrong.check(&[zone()]).await.unwrap_err().kind(),
        ErrorKind::Auth
    );
}

/// A TLS server on a loopback port whose certificate no trust store knows: every handshake
/// fails on the client's side, so no request is ever answered. Returns its port.
fn untrusted_tls_server() -> u16 {
    use std::io::{Read as _, Write as _};
    let key = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
    let chain = vec![key.cert.der().clone()];
    let private = rustls_pki_types::PrivateKeyDer::Pkcs8(key.signing_key.serialize_der().into());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, private)
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let config = config.clone();
            std::thread::spawn(move || {
                let mut conn = rustls::ServerConnection::new(config).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut stream);
                let mut buf = [0u8; 1024];
                // The handshake fails when the client refuses the certificate; were it ever
                // to succeed, the server answers nothing usable.
                if tls.read(&mut buf).is_ok() {
                    let _ = tls.write_all(b"HTTP/1.1 500 Internal Server Error\r\n\r\n");
                }
            });
        }
    });
    port
}

/// `check` never reports verified credentials without an answer from the provider: a refused
/// TLS certificate (an `Error::Config` of the transport) fails the whole check, with or
/// without zones, instead of turning into "zone not found".
#[tokio::test]
async fn route53_check_without_an_answer_is_an_error() {
    let port = untrusted_tls_server();
    let config = settings_for(&format!("https://127.0.0.1:{port}"));
    let client = Route53::new(config, credentials(SECRET, None), &context()).unwrap();
    for zones in [vec![zone()], Vec::new()] {
        match client.check(&zones).await {
            Err(e) => assert_eq!(e.kind(), ErrorKind::Config, "{e:?}"),
            Ok(report) => panic!("{zones:?}: no request was answered: {report:?}"),
        }
    }
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Config, "{e:?}");
}

/// After a batch was accepted (2xx), an answer that does not name the change in the expected
/// form leaves the outcome unknown: `Transient`, not `Protocol` (design section 3.7).
#[tokio::test]
async fn route53_unreadable_answer_to_an_accepted_change_is_transient() {
    let (mock, client) = setup().await;
    for body in [
        "this is not XML".to_owned(),
        format!("<ChangeResourceRecordSetsResponse xmlns=\"{XMLNS}\"/>"),
        format!(
            "<ChangeResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ChangeInfo>\
             <Id>/change/../admin</Id><Status>PENDING</Status></ChangeInfo>\
             </ChangeResourceRecordSetsResponse>"
        ),
    ] {
        let before = writes(&mock);
        mock.faults()
            .push(Fault::on("POST", CHANGE).respond(200, body.clone()));
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{body}: {e:?}");
        assert_eq!(writes(&mock), before + 1, "{body}");
    }
}

/// A `GetChange` answer whose status is neither `PENDING` nor `INSYNC`, or that carries no
/// status, ends the add with `Transient` at that look: the batch was accepted and its outcome is
/// unknown (design section 3.7). Polling stops there, and the batch was applied.
#[tokio::test]
async fn route53_unexpected_change_status_is_transient() {
    let (mock, client) = setup().await;
    let bodies = [
        format!(
            "<GetChangeResponse xmlns=\"{XMLNS}\"><ChangeInfo><Id>C1</Id>\
             <Status>DONE</Status></ChangeInfo></GetChangeResponse>"
        ),
        format!(
            "<GetChangeResponse xmlns=\"{XMLNS}\"><ChangeInfo><Id>C1</Id>\
             <Status>insync</Status></ChangeInfo></GetChangeResponse>"
        ),
        format!(
            "<GetChangeResponse xmlns=\"{XMLNS}\"><ChangeInfo><Id>C1</Id>\
             </ChangeInfo></GetChangeResponse>"
        ),
        "<ErrorResponse/>".to_owned(),
    ];
    for (i, body) in bodies.into_iter().enumerate() {
        let value = format!("status-{i}");
        let writes_before = writes(&mock);
        let looks_before = mock.log().count(Some("GET"), STATUS);
        mock.faults()
            .push(Fault::on("GET", STATUS).respond(200, body.clone()));
        let e = add(&client, &value).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{body}: {e:?}");
        assert!(e.is_retryable(), "{body}");
        assert_eq!(writes(&mock), writes_before + 1, "{body}");
        assert_eq!(
            mock.log().count(Some("GET"), STATUS),
            looks_before + 1,
            "{body}"
        );
        assert_eq!(
            add(&client, &value).await.unwrap(),
            AddOutcome::AlreadyPresent,
            "{body}"
        );
    }
}

// ---- Authentication ----------------------------------------------------------------------------

/// A wrong secret, an unknown access key and missing credentials keys.
#[tokio::test]
async fn route53_auth_refused_and_secret_not_leaked() {
    let mock = Route53Mock::start(Seed::standard()).await;
    let bad = client_with(&mock, "wrong-canary-1", None, &context());
    let e = add(&bad, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {bad:?}").contains("wrong-canary-1"));
    assert_eq!(bad.check(&[]).await.unwrap_err().kind(), ErrorKind::Auth);
    assert_eq!(bad.list_zones().await.unwrap_err().kind(), ErrorKind::Auth);

    let mut config = settings_for(&mock.base_url());
    config.access_key_id = "AKIAUNKNOWN".into();
    let other = Route53::new(config, credentials(SECRET, None), &context()).unwrap();
    assert_eq!(
        other.check(&[zone()]).await.unwrap_err().kind(),
        ErrorKind::Auth
    );
    assert_eq!(writes(&mock), 0);
}

/// Temporary credentials: the session token is sent and signed; without it the provider
/// refuses the request.
#[tokio::test]
async fn route53_session_token_required_and_signed() {
    let mut seed = Seed::standard();
    seed.session_token = Some("sts-token-canary".into());
    let (mock, client) = setup_with(seed).await;
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
    let no_token = client_with(&mock, SECRET, None, &context());
    let e = no_token.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    // An empty session token counts as none.
    let empty = client_with(&mock, SECRET, Some(""), &context());
    assert_eq!(empty.check(&[]).await.unwrap_err().kind(), ErrorKind::Auth);
    assert!(!format!("{client:?}").contains("sts-token-canary"));
}

/// A signature refused for its date is `Auth` with a hint about the clock.
#[tokio::test]
async fn route53_clock_skew_is_auth_with_a_hint() {
    let (mock, client) = setup().await;
    for (code, message) in [
        (
            "SignatureDoesNotMatch",
            "Signature expired: 20260101T000000Z is now earlier than 20260101T000500Z.",
        ),
        ("RequestExpired", "Request has expired."),
    ] {
        mock.faults()
            .push(Fault::on("GET", ZONES).respond(403, error_body(code, message)));
        let e = client.check(&[]).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(e.to_string().contains("clock"), "{e}");
    }
}

// ---- Transport ---------------------------------------------------------------------------------

/// Errors by code: a rate limit (400 `Throttling`, `PriorRequestNotComplete`) is `RateLimited`;
/// a 5xx on a batch is `Transient`; `AccessDenied` is `Forbidden`; another 400 is `Rejected`
/// with the provider's message; nothing of it was written.
#[tokio::test]
async fn route53_errors_mapped() {
    let (mock, client) = setup().await;
    // A throttled read is retried like a 429; throttled on every attempt, it is `RateLimited`.
    mock.faults().push(
        Fault::on("GET", ZONES)
            .times(3)
            .respond(400, error_body("Throttling", "Rate exceeded")),
    );
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(3).respond(
            400,
            error_body("PriorRequestNotComplete", "still processing"),
        ));
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert!(e.is_retryable());
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(500, error_body("InternalFailure", "try again")));
    assert_eq!(
        add(&client, "A").await.unwrap_err().kind(),
        ErrorKind::Transient
    );
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(403, error_body("AccessDenied", "not allowed")));
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(e.to_string().contains("AccessDenied: not allowed"), "{e}");
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(400, error_body("InvalidInput", "bad name")));
    let e = add(&client, "A").await.unwrap_err();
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
    assert!(e.to_string().contains("InvalidInput: bad name"), "{e}");
    assert!(mock.control().rrset(NAME, "TXT").is_none());
    add(&client, "A").await.unwrap();
    assert_eq!(mock.control().txt_values(NAME), ["A"]);
}

/// A refusal carries the `Code` element as the provider code, and a refused batch the error's
/// name `InvalidChangeBatch`; the kinds do not change.
#[tokio::test]
async fn route53_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(400, error_body("InvalidInput", "bad name")));
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("InvalidInput"));
    mock.faults().push(Fault::on("POST", CHANGE).respond(
        400,
        invalid_change_batch_body(&["Invalid Resource Record: something else"]),
    ));
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(
        e.provider_code().map(|c| c.as_str()),
        Some("InvalidChangeBatch")
    );
    // `AccessDenied` is `Forbidden`, which carries no code.
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(403, error_body("AccessDenied", "not allowed")));
    let e = add(&client, "A").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A `Code` that echoes the secret access key or the session token is not carried, and neither
/// appears in the error. Both fit the code's alphabet here, so only the scrubber keeps them out.
#[tokio::test]
async fn route53_provider_code_never_carries_a_credential() {
    let secret = "testOnlySecretKey00000000000000000000000";
    let token = "test-only-session-token-0000";
    let mut seed = Seed::standard();
    seed.secret_access_key = secret.into();
    seed.session_token = Some(token.into());
    let (mock, client) = setup_with(seed).await;
    for echoed in [secret, token] {
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(400, error_body(echoed, "refused")));
        let e = add(&client, "A").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
        assert_eq!(e.provider_code(), None, "{echoed}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(echoed), "{text}");
    }
}

/// Route 53 answers a refused request rate with HTTP 400 and `Throttling` or
/// `PriorRequestNotComplete`. The transport treats it like a 429: a read is retried with
/// back-off and the operation then succeeds.
#[tokio::test]
async fn route53_throttled_read_is_retried() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).respond(400, error_body("Throttling", "Rate exceeded")));
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 2);
    mock.faults().push(Fault::on("GET", RRSETS).respond(
        400,
        error_body("PriorRequestNotComplete", "still processing"),
    ));
    add(&client, "BBB").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 4);
    assert_eq!(mock.control().txt_values(NAME), ["AAA", "BBB"]);
}

/// Route 53 throttles `GetChange` like any other request. A look at an accepted change that is
/// throttled through all its attempts does not end the write: the next look is made after the
/// interval and finds the change `INSYNC`, and the batch is sent once.
#[tokio::test]
async fn route53_throttled_look_is_followed_by_another() {
    let (mock, client) = setup().await;
    mock.control().set_pending_polls(1);
    mock.faults().push(
        Fault::on("GET", STATUS)
            .skip(1)
            .times(3)
            .respond(400, error_body("Throttling", "Rate exceeded")),
    );
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    // One look that finds the change pending, three throttled attempts of the second look,
    // and the look that finds it done.
    assert_eq!(mock.log().count(Some("GET"), STATUS), 5);
    assert_eq!(writes(&mock), 1);
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// What a failed call says about its write (`Error::maybe_applied`): nothing may have been
/// applied when the read fails or the batch is throttled; the outcome is unknown when the batch
/// gets a 5xx answer, and when it was accepted and its status cannot be looked at.
#[tokio::test]
async fn route53_failed_call_says_whether_the_write_may_have_been_applied() {
    let (mock, client) = setup().await;

    // The read fails with all its attempts: no batch was sent.
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(3).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 0);

    // The batch is throttled: the provider's refusal.
    mock.faults()
        .push(Fault::on("POST", CHANGE).respond(400, error_body("Throttling", "Rate exceeded")));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::RateLimited, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // The batch gets a 5xx answer.
    mock.faults().push(Fault::on("POST", CHANGE).status(503));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert!(mock.control().rrset(NAME, "TXT").is_none());

    // The batch is accepted and the look at its status is refused.
    mock.control().set_pending_polls(1);
    mock.faults().push(Fault::on("GET", STATUS).skip(1).respond(
        404,
        error_body(
            "NoSuchChange",
            "A change with the specified change ID does not exist.",
        ),
    ));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// A throttled change batch is not repeated: it is sent once and the result is
/// `RateLimited`, and nothing is written.
#[tokio::test]
async fn route53_throttled_write_is_sent_once() {
    let (mock, client) = setup().await;
    for code in ["Throttling", "PriorRequestNotComplete"] {
        mock.faults()
            .push(Fault::on("POST", CHANGE).respond(400, error_body(code, "slow down")));
        let before = writes(&mock);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::RateLimited, "{code}: {e:?}");
        assert_eq!(writes(&mock), before + 1, "{code}");
        assert!(mock.control().rrset(NAME, "TXT").is_none(), "{code}");
    }
}

/// Every attempt is signed when it is sent: a read repeated after two 5xx answers (back-off of
/// at least 1.5 s in all) carries a later `x-amz-date` than its first attempt, and the mock
/// accepts its signature.
#[tokio::test]
async fn route53_each_attempt_is_signed_anew() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(2).status(503));
    add(&client, "AAA").await.unwrap();
    let reads = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(reads.len(), 3);
    let first = reads[0].header("x-amz-date").unwrap().to_owned();
    let last = reads[2].header("x-amz-date").unwrap().to_owned();
    assert!(last > first, "{first} {last}");
    assert_ne!(
        reads[0].header("authorization"),
        reads[2].header("authorization")
    );
    assert_eq!(mock.control().txt_values(NAME), ["AAA"]);
}

/// A 5xx on a read is retried; three in a row are `Transient`.
#[tokio::test]
async fn route53_server_errors_are_retried_then_transient() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("GET", RRSETS).status(500));
    add(&client, "AAA").await.unwrap();
    mock.faults()
        .push(Fault::on("GET", RRSETS).times(3).status(503));
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 5);
}

/// `GetHostedZone` is used for the configured zone only, and its private flag is honored.
#[tokio::test]
async fn route53_hosted_zone_request() {
    let (mock, _) = setup().await;
    let mut config = settings_for(&mock.base_url());
    config.hosted_zone_id = Some(ZID.into());
    let client = Route53::new(config, credentials(SECRET, None), &context()).unwrap();
    add(&client, "AAA").await.unwrap();
    assert_eq!(mock.log().count(Some("GET"), ZONE), 1);
    assert_eq!(mock.log().count(Some("GET"), ZONES), 0);
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn route53_from_json_builds_the_client() {
    let mock = Route53Mock::start(Seed::standard()).await;
    let settings = serde_json::json!({
        "access_key_id": ACCESS_KEY,
        "base_url": mock.base_url(),
        "change_poll_ms": 250,
    });
    let client = AnyProvider::from_json(
        ProviderId::Route53,
        &settings.to_string(),
        &SecretString::from(format!(
            "{{\"secret_access_key\": \"{SECRET}\", \"other\": 1}}"
        )),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Route53);
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn route53_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let base = || {
        serde_json::json!({
            "access_key_id": ACCESS_KEY,
            "base_url": "http://127.0.0.1:1",
        })
    };
    let with = |key: &str, value: serde_json::Value| {
        let mut settings = base();
        settings[key] = value;
        settings
    };
    let secret = serde_json::json!({"secret_access_key": "s"}).to_string();
    let cases = [
        (
            {
                let mut s = base();
                s.as_object_mut().unwrap().remove("access_key_id");
                s
            },
            secret.clone(),
            "access_key_id",
        ),
        (
            with(canary, serde_json::json!(canary)),
            secret.clone(),
            "unknown keys",
        ),
        (
            with("access_key_id", serde_json::json!(format!("{canary}/x"))),
            secret.clone(),
            "access_key_id",
        ),
        (
            with("access_key_id", serde_json::json!("")),
            secret.clone(),
            "access_key_id",
        ),
        (
            with("hosted_zone_id", serde_json::json!(format!("../{canary}"))),
            secret.clone(),
            "hosted_zone_id",
        ),
        (with("ttl", serde_json::json!(0)), secret.clone(), "ttl"),
        (
            with("ttl", serde_json::json!(86_401)),
            secret.clone(),
            "ttl",
        ),
        (
            with("change_poll_ms", serde_json::json!(100)),
            secret.clone(),
            "change_poll_ms",
        ),
        (
            with(
                "base_url",
                serde_json::json!(format!("https://u:{canary}@route53.example")),
            ),
            secret.clone(),
            "base_url",
        ),
        (
            with(
                "base_url",
                serde_json::json!("http://127.0.0.1:1/2013-04-01"),
            ),
            secret.clone(),
            "base_url",
        ),
        (
            with("base_url", serde_json::json!("http://example.com")),
            secret.clone(),
            "base_url",
        ),
        (
            base(),
            serde_json::json!({"password": canary}).to_string(),
            "secret_access_key",
        ),
        (
            base(),
            serde_json::json!({"secret_access_key": ""}).to_string(),
            "secret_access_key",
        ),
        (
            base(),
            serde_json::json!({"secret_access_key": "s", "session_token": format!("{canary}\n")})
                .to_string(),
            "session_token",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::Route53,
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
/// round; the defaults agree.
#[test]
fn route53_config_keys_match_metadata() {
    let meta = ProviderId::Route53.meta();
    let mut config = Route53Config::new("AKIA".into());
    config.hosted_zone_id = Some("Z1".into());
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
    assert_eq!(secret, ["secret_access_key", "session_token"]);
    for field in meta.fields.iter().filter(|f| f.required) {
        assert!(["access_key_id", "secret_access_key"].contains(&field.key));
    }
    let defaults = serde_json::to_value(Route53Config::new(String::new())).unwrap();
    for field in meta.fields.iter().filter(|f| f.default.is_some()) {
        let value = &defaults[field.key];
        let text = value
            .as_str()
            .map_or_else(|| value.to_string(), str::to_owned);
        assert_eq!(Some(text.as_str()), field.default, "{}", field.key);
    }
}

// ---- Record level ------------------------------------------------------------------------------

/// An owner name of most record-level tests.
const REC: &str = "rec.example.org";

/// DS wire data: key tag 12345, algorithm 13, digest type 2, a 32-octet digest.
fn ds_wire() -> Vec<u8> {
    let mut wire = vec![0x30, 0x39, 13, 2];
    wire.extend([0xab; 32]);
    wire
}

/// NAPTR wire data: order 100, preference 10, "u", "E2U+sip", a regexp with `\` and `"`, and
/// the root as replacement.
fn naptr_wire() -> Vec<u8> {
    let mut wire = vec![0, 100, 0, 10];
    for string in [&b"u"[..], b"E2U+sip", b"!^(\\+1)$!sip:\"x\"@example.com!"] {
        wire.push(u8::try_from(string.len()).unwrap());
        wire.extend_from_slice(string);
    }
    wire.push(0);
    wire
}

fn wire_text(rtype: RecordType, wire: &[u8]) -> String {
    RecordData::from_wire(rtype, wire)
        .unwrap()
        .as_str()
        .to_owned()
}

/// Every writable type goes through set, get and list with canonical equality, is written in
/// the documented `Value` form, is `Unchanged` on a repeat without a write, and is deleted
/// under an exact expectation; with the apex, a wildcard, an internationalized name, a long
/// TXT value, a TXT value with octets outside printable ASCII and multi-value sets.
#[tokio::test]
async fn route53_record_round_trips() {
    let (mock, client) = setup().await;
    let long = "k".repeat(300);
    let long_txt = Txt::new(long.as_bytes()).unwrap().to_data().unwrap();
    let odd_txt = Txt::new("caf\u{e9} \"q\"".as_bytes())
        .unwrap()
        .to_data()
        .unwrap();
    let spf_txt = {
        let mut wire = vec![11];
        wire.extend_from_slice(b"v=spf1 -all");
        wire_text(spf(), &wire)
    };
    let ds_txt = wire_text(ds(), &ds_wire());
    let naptr_txt = wire_text(naptr(), &naptr_wire());
    let tlsa = format!("3 1 1 {}", "0a".repeat(32));
    let sshfp = format!("4 2 {}", "ab".repeat(32));
    #[allow(clippy::type_complexity)] // Reason: a table of test cases.
    let cases: Vec<(&str, RecordType, Vec<String>, Vec<String>)> = vec![
        (
            "example.org",
            RecordType::A,
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
            vec!["192.0.2.1".into(), "192.0.2.2".into()],
        ),
        (
            REC,
            RecordType::AAAA,
            vec!["2001:db8::1".into()],
            vec!["2001:db8:0:0:0:0:0:1".into()],
        ),
        (
            "example.org",
            RecordType::CAA,
            vec![
                "0 issue \"ca.example.net\"".into(),
                "128 iodef \"mailto:ops@example.org\"".into(),
            ],
            vec![
                "0 issue \"ca.example.net\"".into(),
                "128 iodef \"mailto:ops@example.org\"".into(),
            ],
        ),
        (
            "cname.example.org",
            RecordType::CNAME,
            vec!["target.example.net.".into()],
            vec!["target.example.net.".into()],
        ),
        (
            "sub.example.org",
            ds(),
            vec![ds_txt.clone()],
            vec![format!("12345 13 2 {}", "ab".repeat(32))],
        ),
        (
            REC,
            RecordType::HTTPS,
            vec!["1 . alpn=\"h2,h3\" port=8443".into()],
            vec!["1 . alpn=\"h2,h3\" port=8443".into()],
        ),
        (
            "example.org",
            RecordType::MX,
            vec!["10 mail.example.org.".into(), "20 mx2.example.net.".into()],
            vec!["10 mail.example.org.".into(), "20 mx2.example.net.".into()],
        ),
        (
            REC,
            naptr(),
            vec![naptr_txt.clone()],
            vec!["100 10 \"u\" \"E2U+sip\" \"!^(\\\\+1)$!sip:\\\"x\\\"@example.com!\" .".into()],
        ),
        (
            "sub.example.org",
            RecordType::NS,
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
            vec!["ns1.example.net.".into(), "ns2.example.net.".into()],
        ),
        (
            "ptr.example.org",
            RecordType::PTR,
            vec!["host.example.net.".into()],
            vec!["host.example.net.".into()],
        ),
        (
            REC,
            spf(),
            vec![spf_txt.clone()],
            vec!["\"v=spf1 -all\"".into()],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            vec!["10 20 5060 sip.example.org.".into(), "0 0 0 .".into()],
            vec!["10 20 5060 sip.example.org.".into(), "0 0 0 .".into()],
        ),
        (
            REC,
            RecordType::SSHFP,
            vec![
                "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49".into(),
                sshfp.clone(),
            ],
            vec![
                "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49".into(),
                sshfp.clone(),
            ],
        ),
        (
            "_svc.example.org",
            RecordType::SVCB,
            vec!["0 svc.example.net.".into()],
            vec!["0 svc.example.net.".into()],
        ),
        (
            "_443._tcp.example.org",
            RecordType::TLSA,
            vec![tlsa.clone()],
            vec![tlsa.clone()],
        ),
        (
            "*.example.org",
            RecordType::TXT,
            vec![
                "\"v=spf1 mx -all\"".into(),
                long_txt.as_str().to_owned(),
                odd_txt.as_str().to_owned(),
            ],
            vec![
                "\"v=spf1 mx -all\"".into(),
                format!("\"{}\" \"{}\"", "k".repeat(255), "k".repeat(45)),
                "\"caf\\303\\251 \\\"q\\\"\"".into(),
            ],
        ),
        (
            "xn--bcher-kva.example.org",
            RecordType::TXT,
            vec!["\"idn\"".into()],
            vec!["\"idn\"".into()],
        ),
    ];
    for (name, rtype, texts, api) in &cases {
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
        let mut values = stored.values.clone();
        values.sort_unstable();
        let mut expected = api.clone();
        expected.sort_unstable();
        assert_eq!(values, expected, "{rtype}: written in the documented form");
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
    for (name, rtype, texts, _) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
        assert!(
            listing.rrsets.contains(&wanted),
            "{rtype} {name} not listed"
        );
    }
    // The SOA and the apex NS set of the zone are listed too.
    for rtype in [RecordType::SOA, RecordType::NS] {
        assert!(
            listing
                .rrsets
                .iter()
                .any(|set| set.name() == &zone() && set.rtype() == rtype),
            "{rtype}"
        );
    }
    for (name, rtype, texts, _) in cases.iter().rev() {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, Some(300), &texts);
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
    let left: Vec<String> = mock
        .control()
        .rrsets()
        .iter()
        .filter(|r| r.zone_id == ZID)
        .map(|r| r.rtype.clone())
        .collect();
    assert_eq!(left, ["SOA", "NS"]);
}

/// Values the API returns in another valid spelling read as canonical data equal to the
/// canonical form; writing the same set back is `Unchanged` and leaves the provider's text.
#[tokio::test]
async fn route53_reads_provider_spellings() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (rtype, provider, canonical) in [
        (
            "AAAA",
            "2001:0db8:85a3:0:0:8a2e:0370:7334",
            "2001:db8:85a3::8a2e:370:7334".to_owned(),
        ),
        (
            "MX",
            "10 MAIL.Example.org",
            "10 mail.example.org.".to_owned(),
        ),
        (
            "CNAME",
            "target.example.net",
            "target.example.net.".to_owned(),
        ),
        ("TXT", "\"a\" \"b\"", "\"ab\"".to_owned()),
        ("TXT", "\"caf\\351\"", "\"caf\\233\"".to_owned()),
        (
            "SSHFP",
            "1 1 09F6A01D2175742B257C6B98B7C72C44C4040683",
            "1 1 09f6a01d2175742b257c6b98b7c72c44c4040683".to_owned(),
        ),
        (
            "DS",
            "12345 13 2 ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB",
            wire_text(ds(), &ds_wire()),
        ),
    ] {
        let name = format!("{}.example.org", rtype.to_lowercase());
        control.insert_rrset(ZID, &name, rtype, 600, &[provider]);
        let rtype: RecordType = rtype.parse().unwrap();
        let read = client
            .get_rrset(&zone(), &dn(&name), rtype)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            read,
            rrset(&name, rtype, Some(600), &[&canonical]),
            "{rtype}"
        );
        let before = writes(&mock);
        assert_eq!(
            client
                .set_rrset(
                    &zone(),
                    &rrset(&name, rtype, None, &[&canonical]),
                    Expect::Any
                )
                .await
                .unwrap(),
            SetOutcome::Unchanged
        );
        assert_eq!(writes(&mock), before);
        assert_eq!(
            control.rrset(&name, &rtype.to_string()).unwrap().values,
            [provider]
        );
        control.delete_rrset(&name, &rtype.to_string());
    }
}

#[tokio::test]
async fn route53_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZID, REC, "A", 600, &["192.0.2.1"]);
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
    assert_eq!(control.rrset(REC, "A").unwrap().values, ["192.0.2.1"]);

    // The expectation holds, with the TTL and without one: one batch, `DELETE` of the expected
    // set as read and `CREATE` of the new one.
    let current = rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&current))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let batch = mock.control().batches().pop().unwrap();
    assert!(
        batch.contains(
            "<Change><Action>DELETE</Action><ResourceRecordSet><Name>rec.example.org.</Name>\
             <Type>A</Type><TTL>600</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.1\
             </Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>\
             <Change><Action>CREATE</Action><ResourceRecordSet><Name>rec.example.org.</Name>\
             <Type>A</Type><TTL>600</TTL><ResourceRecords><ResourceRecord><Value>192.0.2.9\
             </Value></ResourceRecord></ResourceRecords></ResourceRecordSet></Change>"
        ),
        "{batch}"
    );
    // `Absent` is a bare `CREATE`.
    assert_eq!(
        client
            .set_rrset(&zone(), &missing, Expect::Absent)
            .await
            .unwrap(),
        SetOutcome::Created
    );
    let batch = mock.control().batches().pop().unwrap();
    assert!(!batch.contains("DELETE"), "{batch}");
    assert_eq!(writes(&mock), 2);
}

/// `Expect::Any` replaces the records with `DELETE` as read plus `CREATE` (never `UPSERT`);
/// the TTL is kept unless one is requested; a value the client cannot decode is written back
/// exactly as read when the caller keeps it, and cannot be introduced otherwise.
#[tokio::test]
async fn route53_set_any_replaces_and_keeps_ttl() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // A value in a spelling of its own stays as read when the caller keeps its value.
    control.insert_rrset(ZID, REC, "TXT", 900, &["\"a\"   \"b\"", "\"old\""]);
    let wanted = rrset(REC, RecordType::TXT, None, &["\"ab\"", "\"new\""]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let stored = control.rrset(REC, "TXT").unwrap();
    assert_eq!(stored.ttl, 900);
    assert_eq!(stored.values, ["\"a\"   \"b\"", "\"new\""]);
    let batch = control.batches().pop().unwrap();
    assert!(!batch.contains("UPSERT"), "{batch}");
    let delete = batch.find("<Action>DELETE</Action>").unwrap();
    let create = batch.find("<Action>CREATE</Action>").unwrap();
    assert!(delete < create, "{batch}");
    assert!(
        batch.contains(
            "<TTL>900</TTL><ResourceRecords><ResourceRecord><Value>&quot;a&quot;   \
             &quot;b&quot;</Value></ResourceRecord><ResourceRecord><Value>&quot;old&quot;\
             </Value>"
        ),
        "{batch}"
    );

    // A value the client cannot decode (a name with an octal escape) is non-canonical data,
    // written back exactly as read when the caller keeps it.
    let sub = "sub.example.org";
    control.insert_rrset(
        ZID,
        sub,
        "NS",
        900,
        &["ns1.example.net.", "odd\\052ns.example.net."],
    );
    let read = client
        .get_rrset(&zone(), &dn(sub), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let odd = read
        .records()
        .iter()
        .find(|r| !r.is_canonical())
        .unwrap()
        .clone();
    assert_eq!(odd.as_str(), "odd\\052ns.example.net.");
    let keep = RrSet::new(
        dn(sub),
        RecordType::NS,
        None,
        [odd.clone(), rd(RecordType::NS, "ns2.example.net.")],
    )
    .unwrap();
    assert_eq!(
        client.set_rrset(&zone(), &keep, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        control.rrset(sub, "NS").unwrap().values,
        ["odd\\052ns.example.net.", "ns2.example.net."]
    );

    // A requested TTL replaces the TTL.
    let wanted = rrset(REC, RecordType::TXT, Some(120), &["\"only\""]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let stored = control.rrset(REC, "TXT").unwrap();
    assert_eq!(
        (stored.ttl, stored.values),
        (120, vec!["\"only\"".to_owned()])
    );

    // A new set gets the configured TTL.
    let wanted = rrset("new.example.org", RecordType::A, None, &["192.0.2.5"]);
    client
        .set_rrset(&zone(), &wanted, Expect::Any)
        .await
        .unwrap();
    assert_eq!(control.rrset("new.example.org", "A").unwrap().ttl, 60);

    // Non-canonical data that the rrset does not hold, and values the client cannot encode,
    // are refused after the read and before any write.
    let before = writes(&mock);
    let foreign = RrSet::new(dn("other.example.org"), RecordType::NS, None, [odd]).unwrap();
    let e = client
        .set_rrset(&zone(), &foreign, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for (rtype, text) in [
        (RecordType::TXT, "\"back\\\\slash\""),
        (RecordType::CAA, "0 issue \"a\\\"b\""),
        (RecordType::SVCB, "1 . key65000=\"x\""),
        (RecordType::HTTPS, "40000 example.net."),
    ] {
        let e = client
            .set_rrset(&zone(), &rrset(REC, rtype, None, &[text]), Expect::Any)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{rtype}: {e:?}");
    }
    assert_eq!(writes(&mock), before);
}

/// Delete with each expectation; a missing set is `NotPresent`; `Absent` has no meaning.
#[tokio::test]
async fn route53_delete_rrset_expectations() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZID, REC, "MX", 600, &["10 mail.example.org."]);
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::MX, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::MX, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.rrset(REC, "MX").is_none());
    let batch = control.batches().pop().unwrap();
    assert!(
        batch.contains(
            "<Action>DELETE</Action><ResourceRecordSet><Name>rec.example.org.</Name>\
             <Type>MX</Type><TTL>600</TTL>"
        ),
        "{batch}"
    );
    let before = writes(&mock);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::MX, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    control.insert_rrset(ZID, REC, "MX", 600, &["10 mail.example.org."]);
    let exact = rrset(REC, RecordType::MX, None, &["10 mail.example.org."]);
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::MX, Expect::Matches(&exact))
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert_eq!(writes(&mock), before + 1);
}

/// SOA, the apex NS set and a query type are refused before any request.
#[tokio::test]
async fn route53_protected_sets_send_nothing() {
    let (mock, client) = setup().await;
    let soa = rrset(
        "example.org",
        RecordType::SOA,
        None,
        &["ns.example.net. admin.example.org. 1 7200 900 1209600 86400"],
    );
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
    let ns = rrset("example.org", RecordType::NS, None, &["ns.example.net."]);
    let e = client
        .set_rrset(&zone(), &ns, Expect::Any)
        .await
        .unwrap_err();
    // The apex NS set is writable at Route 53 since 0.5, under `Expect::Matches` only.
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .set_rrset(&zone(), &ns, Expect::Absent)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    // The expected set must be about the operation's name and type.
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1"]);
    let other = rrset("other.example.org", RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &a, Expect::Matches(&other))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    // Names outside the zone.
    let outside = rrset("example.net", RecordType::A, None, &["192.0.2.1"]);
    let e = client
        .set_rrset(&zone(), &outside, Expect::Any)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
    let e = client
        .delete_rrset(&zone(), &dn("badexample.org"), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::NameOutsideZone { .. }), "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    // SOA can be read.
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::SOA)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.ttl(), Some(RrsetTtl::from_secs(900).unwrap()));
}

/// The API's TTL range, 0 to 2147483647, is the capabilities' range: every TTL the model holds
/// is accepted, the bounds and a delegation's 172800 included.
#[tokio::test]
async fn route53_record_ttl_bounds() {
    let (mock, client) = setup().await;
    assert!(Ttl::from_secs(2_147_483_648).is_err());
    for ttl in [0, 1, 86_400, 86_401, 172_800, 2_147_483_647] {
        let set = rrset(REC, RecordType::A, Some(ttl), &["192.0.2.1"]);
        client.set_rrset(&zone(), &set, Expect::Any).await.unwrap();
        assert_eq!(mock.control().rrset(REC, "A").unwrap().ttl, u64::from(ttl));
    }
}

/// An rrset holds at most 400 records: a larger request is refused before any request.
#[tokio::test]
async fn route53_record_level_record_limit() {
    let (mock, client) = setup().await;
    let texts: Vec<String> = (0..401).map(|i| format!("\"v{i}\"")).collect();
    let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::TXT, None, &texts),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty());
    client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::TXT, None, &texts[..400]),
            Expect::Any,
        )
        .await
        .unwrap();
    assert_eq!(mock.control().rrset(REC, "TXT").unwrap().values.len(), 400);
}

/// The listing reports what the model cannot hold, one entry per name and type, and never
/// drops it: routing-policy sets, an alias, a set bound to a health check, a type name the crate
/// does not know and an owner name that is not a valid domain name. Text the client cannot make
/// canonical is listed as non-canonical data. Record-level operations at a name and type that
/// holds a policy set or an alias are refused before any write, and so are the TXT value
/// operations.
#[tokio::test]
async fn route53_listing_reports_skipped_sets() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZID, REC, "A", 600, &["192.0.2.1"]);
    for (id, weight) in [("one", 10), ("two", 20)] {
        control.insert_policy_set(
            ZID,
            "weighted.example.org",
            "A",
            Some(id),
            &format!("<Weight>{weight}</Weight>"),
            60,
            &["192.0.2.10"],
        );
    }
    control.insert_policy_set(
        ZID,
        "geo.example.org",
        "TXT",
        Some("eu"),
        "<GeoLocation><ContinentCode>EU</ContinentCode></GeoLocation>",
        60,
        &["\"geo\""],
    );
    control.insert_alias(
        ZID,
        "alias.example.org",
        "A",
        "d111111abcdef8.cloudfront.net.",
    );
    control.insert_policy_set(
        ZID,
        "health.example.org",
        "A",
        None,
        "<HealthCheckId>abcdef11-2222-3333-4444-555555fedcba</HealthCheckId>",
        60,
        &["192.0.2.20"],
    );
    control.insert_rrset(ZID, "odd.example.org", "A", 600, &["not-an-address"]);
    control.insert_rrset(ZID, "w.example.org", "WIZARD", 600, &["magic"]);
    control.insert_rrset(ZID, "a b.example.org", "A", 600, &["192.0.2.30"]);

    let listing = client.list_rrsets(&zone()).await.unwrap();
    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.as_str().to_owned(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by_key(|s| format!("{s:?}"));
    assert_eq!(
        skipped,
        [
            (
                "alias.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::UnsupportedName
            ),
            (
                "geo.example.org.".to_owned(),
                "TXT".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "health.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
            (
                "w.example.org.".to_owned(),
                "WIZARD".to_owned(),
                SkipReason::UnknownType
            ),
            (
                "weighted.example.org.".to_owned(),
                "A".to_owned(),
                SkipReason::NotPlainRecords
            ),
        ]
    );
    let odd = listing
        .rrsets
        .iter()
        .find(|set| set.name() == &dn("odd.example.org"))
        .unwrap();
    assert!(!odd.records()[0].is_canonical());
    assert_eq!(odd.records()[0].as_str(), "not-an-address");
    assert!(
        listing
            .rrsets
            .contains(&rrset(REC, RecordType::A, Some(600), &["192.0.2.1"]))
    );
    let warned = capture
        .entries()
        .iter()
        .any(|e| e.target == "zonewright::rrsets");
    assert!(warned, "no warning about skipped sets");

    // Nothing at those names and types is read as an rrset or changed.
    let before = writes(&mock);
    for (name, rtype) in [
        ("weighted.example.org", RecordType::A),
        ("alias.example.org", RecordType::A),
        ("health.example.org", RecordType::A),
        ("geo.example.org", RecordType::TXT),
    ] {
        let e = client
            .get_rrset(&zone(), &dn(name), rtype)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
        let e = client
            .set_rrset(
                &zone(),
                &rrset(
                    name,
                    rtype,
                    None,
                    &[if rtype == RecordType::A {
                        "192.0.2.99"
                    } else {
                        "\"x\""
                    }],
                ),
                Expect::Any,
            )
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
        let e = client
            .delete_rrset(&zone(), &dn(name), rtype, Expect::Any)
            .await
            .unwrap_err();
        assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    }
    let e = client
        .add_txt_value(&zone(), &dn("geo.example.org"), &txt("v"), None)
        .await
        .unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    // A health check on a simple set is refused by the TXT value operations too.
    control.insert_policy_set(
        ZID,
        NAME,
        "TXT",
        None,
        "<HealthCheckId>abcdef11-2222-3333-4444-555555fedcba</HealthCheckId>",
        60,
        &["\"checked\""],
    );
    let e = remove(&client, "checked").await.unwrap_err();
    assert!(matches!(e, Error::Rejected { status: None, .. }), "{e:?}");
    assert_eq!(writes(&mock), before);
}

/// A listing longer than one page is read to the end, also when routing-policy sets of one
/// name and type straddle a page boundary (`NextRecordIdentifier`).
#[tokio::test]
async fn route53_listing_reads_every_page() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for i in 0..297 {
        control.insert_rrset(
            ZID,
            &format!("h{i:03}.example.org"),
            "A",
            60,
            &["192.0.2.1"],
        );
    }
    for id in ["a", "b", "c", "d"] {
        control.insert_policy_set(
            ZID,
            "weighted.example.org",
            "A",
            Some(id),
            "<Weight>1</Weight>",
            60,
            &["192.0.2.2"],
        );
    }
    for i in 0..5 {
        control.insert_rrset(ZID, &format!("z{i}.example.org"), "A", 60, &["192.0.2.3"]);
    }
    let listing = client.list_rrsets(&zone()).await.unwrap();
    // SOA, NS, 297 + 5 plain sets; one skipped entry for the four policy sets.
    assert_eq!(listing.rrsets.len(), 304);
    assert_eq!(listing.skipped.len(), 1, "{:?}", listing.skipped);
    let reads = mock.log().matching(Some("GET"), RRSETS);
    assert_eq!(reads.len(), 2);
    assert!(
        reads[1].query.as_deref().unwrap().contains("identifier="),
        "{:?}",
        reads[1].query
    );
}

/// An rrset listing that says it is truncated without naming the next page, that lacks its
/// list or its truncation flag, or that does not advance, is an error, never a shorter result.
#[tokio::test]
async fn route53_truncated_rrset_listing_is_protocol() {
    let (mock, client) = setup().await;
    let set = "<ResourceRecordSet><Name>example.org.</Name><Type>A</Type><TTL>60</TTL>\
               <ResourceRecords><ResourceRecord><Value>192.0.2.1</Value></ResourceRecord>\
               </ResourceRecords></ResourceRecordSet>";
    for body in [
        format!(
            "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>{set}\
             </ResourceRecordSets><IsTruncated>true</IsTruncated></ListResourceRecordSetsResponse>"
        ),
        format!(
            "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><IsTruncated>false</IsTruncated>\
             </ListResourceRecordSetsResponse>"
        ),
        format!(
            "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>{set}\
             </ResourceRecordSets></ListResourceRecordSetsResponse>"
        ),
    ] {
        mock.faults()
            .push(Fault::on("GET", RRSETS).respond(200, body.clone()));
        let e = client.list_rrsets(&zone()).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol, "{body}: {e:?}");
    }
    let stuck = format!(
        "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>{set}\
         </ResourceRecordSets><IsTruncated>true</IsTruncated><NextRecordName>a.example.org.\
         </NextRecordName><NextRecordType>A</NextRecordType></ListResourceRecordSetsResponse>"
    );
    mock.faults()
        .push(Fault::on("GET", RRSETS).always().respond(200, stuck));
    let e = client.list_rrsets(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.faults().clear();
    // A read of one rrset without its list writes nothing.
    mock.faults().push(Fault::on("GET", RRSETS).respond(
        200,
        format!("<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"/>"),
    ));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.1"]),
            Expect::Any,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// True for a request whose query string holds `part`.
fn query_has(part: &'static str) -> impl Fn(&LoggedRequest) -> bool + Send + Sync + 'static {
    move |request| request.query.as_deref().is_some_and(|q| q.contains(part))
}

/// True for a request whose query string does not hold `part`: the first page of a listing.
fn query_lacks(part: &'static str) -> impl Fn(&LoggedRequest) -> bool + Send + Sync + 'static {
    move |request| !request.query.as_deref().is_some_and(|q| q.contains(part))
}

/// One page of a hosted zone listing that holds zone `id` with `name` and continues at
/// `next_id`.
fn zone_page_to(name: &str, id: &str, next_name: &str, next_id: &str) -> String {
    format!(
        "<ListHostedZonesByNameResponse xmlns=\"{XMLNS}\"><HostedZones><HostedZone>\
         <Id>/hostedzone/{id}</Id><Name>{name}</Name><Config><PrivateZone>false</PrivateZone>\
         </Config></HostedZone></HostedZones><IsTruncated>true</IsTruncated>\
         <NextDNSName>{next_name}</NextDNSName><NextHostedZoneId>{next_id}</NextHostedZoneId>\
         </ListHostedZonesByNameResponse>"
    )
}

/// A listing whose pages lead in a circle (the first page to B, B to C, C back to B) is an
/// error at the page that names a place the listing has been at, for each of the three
/// listings of the client: the hosted zones, the zones of one name, and the rrsets of a zone.
/// The next place always differs from the current one, so only the comparison with every
/// earlier place ends it; the page limit would end it after a thousand requests.
#[tokio::test]
async fn route53_listing_that_goes_in_a_circle_is_protocol() {
    let circle = |e: &Error| {
        assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
        assert!(e.to_string().contains("already read"), "{e}");
    };

    // Every hosted zone.
    let (mock, client) = setup().await;
    for (first, body) in [
        (None, zone_page_to("a.example.", "ZA", "b.example.", "ZB")),
        (
            Some("hostedzoneid=ZB"),
            zone_page_to("b.example.", "ZB", "c.example.", "ZC"),
        ),
        (
            Some("hostedzoneid=ZC"),
            zone_page_to("c.example.", "ZC", "b.example.", "ZB"),
        ),
    ] {
        let fault = Fault::on("GET", ZONES).always().respond(200, body);
        mock.faults().push(match first {
            None => fault.when(query_lacks("hostedzoneid=")),
            Some(part) => fault.when(query_has(part)),
        });
    }
    circle(&client.list_zones().await.unwrap_err());
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);

    // The zones of one name: every page holds a zone with the name, so the lookup goes on.
    let (mock, client) = setup().await;
    for (first, body) in [
        (
            None,
            zone_page_to("example.org.", "ZA", "example.org.", "ZB"),
        ),
        (
            Some("hostedzoneid=ZB"),
            zone_page_to("example.org.", "ZB", "example.org.", "ZC"),
        ),
        (
            Some("hostedzoneid=ZC"),
            zone_page_to("example.org.", "ZC", "example.org.", "ZB"),
        ),
    ] {
        let fault = Fault::on("GET", ZONES).always().respond(200, body);
        mock.faults().push(match first {
            None => fault.when(query_lacks("hostedzoneid=")),
            Some(part) => fault.when(query_has(part)),
        });
    }
    circle(&client.check(&[zone()]).await.unwrap_err());
    assert_eq!(mock.log().count(Some("GET"), ZONES), 3);

    // The rrsets of a zone.
    let (mock, client) = setup().await;
    let page_to = |own: &str, next: &str| {
        format!(
            "<ListResourceRecordSetsResponse xmlns=\"{XMLNS}\"><ResourceRecordSets>\
             <ResourceRecordSet><Name>{own}</Name><Type>A</Type><TTL>60</TTL><ResourceRecords>\
             <ResourceRecord><Value>192.0.2.1</Value></ResourceRecord></ResourceRecords>\
             </ResourceRecordSet></ResourceRecordSets><IsTruncated>true</IsTruncated>\
             <NextRecordName>{next}</NextRecordName><NextRecordType>A</NextRecordType>\
             </ListResourceRecordSetsResponse>"
        )
    };
    for (first, body) in [
        (None, page_to("a.example.org.", "b.example.org.")),
        (
            Some("name=b.example.org"),
            page_to("b.example.org.", "c.example.org."),
        ),
        (
            Some("name=c.example.org"),
            page_to("c.example.org.", "b.example.org."),
        ),
    ] {
        let fault = Fault::on("GET", RRSETS).always().respond(200, body);
        mock.faults().push(match first {
            None => fault.when(query_lacks("name=")),
            Some(part) => fault.when(query_has(part)),
        });
    }
    circle(&client.list_rrsets(&zone()).await.unwrap_err());
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 3);
}

/// Records at other names and of other types at the same name are untouched by every
/// operation, also when the listing's next rrset in sort order is one of them.
#[tokio::test]
async fn route53_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.insert_rrset(ZID, REC, "AAAA", 300, &["2001:db8::5"]);
    control.insert_rrset(ZID, REC, "TXT", 300, &["\"keep\""]);
    control.insert_rrset(ZID, "x.rec.example.org", "A", 300, &["192.0.2.8"]);
    control.insert_rrset(ZID, "rec2.example.org", "A", 300, &["192.0.2.9"]);
    let before: Vec<_> = control.rrsets();
    // The next rrset after (rec, A) is (rec, AAAA): not ours.
    assert_eq!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap(),
        None
    );
    let a = rrset(REC, RecordType::A, None, &["192.0.2.1", "192.0.2.2"]);
    client.set_rrset(&zone(), &a, Expect::Absent).await.unwrap();
    let a2 = rrset(REC, RecordType::A, None, &["192.0.2.3"]);
    client.set_rrset(&zone(), &a2, Expect::Any).await.unwrap();
    client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap();
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(control.rrsets(), before);
}

/// Two writers on one name from clients sharing a `Context` are serialized: the second reads
/// what the first wrote, and no batch is refused.
#[tokio::test]
async fn route53_concurrent_sets_are_serialized() {
    let mock = Route53Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = client_with(&mock, SECRET, None, &ctx);
    let b = client_with(&mock, SECRET, None, &ctx);
    mock.faults()
        .push(Fault::on("POST", CHANGE).delay(Duration::from_millis(300)));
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
    assert_eq!(writes(&mock), 1);
    mock.faults()
        .push(Fault::on("POST", CHANGE).delay(Duration::from_millis(300)));
    let (rd_, rs) = tokio::join!(
        a.delete_rrset(&zone, &rec, RecordType::A, Expect::Any),
        b.set_rrset(&zone, &second, Expect::Any),
    );
    rd_.unwrap();
    rs.unwrap();
    // Every batch was accepted: none was built from a stale read.
    assert_eq!(writes(&mock), mock.control().batches().len());
}

/// A change by another writer between the read and the write makes Route 53 refuse the batch;
/// the operation runs once more from the read and evaluates the expectation against the new
/// state; a second refusal is `Conflict`. A hosted zone recreated in between is looked up again.
#[tokio::test]
async fn route53_record_conflict_runs_again() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    control.insert_rrset(ZID, REC, "A", 600, &["192.0.2.1"]);
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.insert_rrset(ZID, REC, "A", 600, &["192.0.2.1", "198.51.100.1"]);
    }));
    let wanted = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), 2);
    assert_eq!(control.rrset(REC, "A").unwrap().values, ["192.0.2.9"]);

    // Under `Matches`, the second run sees the change and fails the expectation.
    let current = rrset(REC, RecordType::A, None, &["192.0.2.9"]);
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.insert_rrset(ZID, REC, "A", 600, &["203.0.113.1"]);
    }));
    let e = client
        .set_rrset(
            &zone(),
            &rrset(REC, RecordType::A, None, &["192.0.2.10"]),
            Expect::Matches(&current),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(control.rrset(REC, "A").unwrap().values, ["203.0.113.1"]);

    // A set created after an `Absent` read: the bare CREATE is refused, the re-run fails.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.insert_rrset(ZID, "late.example.org", "A", 600, &["203.0.113.2"]);
    }));
    let e = client
        .set_rrset(
            &zone(),
            &rrset("late.example.org", RecordType::A, None, &["192.0.2.1"]),
            Expect::Absent,
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(
        control.rrset("late.example.org", "A").unwrap().values,
        ["203.0.113.2"]
    );

    // Two refusals in a row: `Conflict`, retryable, the foreign change kept.
    let before = writes(&mock);
    let hook = control.clone();
    let counter = Arc::new(std::sync::atomic::AtomicU32::new(0));
    mock.faults()
        .push(Fault::on("POST", CHANGE).times(2).run(move || {
            let n = counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hook.insert_rrset(
                ZID,
                REC,
                "A",
                600,
                &[["198.51.100.7", "198.51.100.8"][n as usize % 2]],
            );
        }));
    let e = client
        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Conflict, "{e:?}");
    assert!(e.is_retryable());
    assert_eq!(writes(&mock), before + 2);
    assert_eq!(control.rrset(REC, "A").unwrap().values, ["198.51.100.8"]);

    // A refusal for another reason, the set unchanged: the refusal, sent once.
    let before = writes(&mock);
    mock.faults().push(Fault::on("POST", CHANGE).respond(
        400,
        invalid_change_batch_body(&["Invalid Resource Record: something else"]),
    ));
    let e = client
        .set_rrset(&zone(), &wanted, Expect::Any)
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
    assert_eq!(writes(&mock), before + 1);

    // The zone recreated between the read and the write, then between the read and a delete.
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.recreate_zone("example.org");
    }));
    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Any)
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let hook = control.clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        hook.recreate_zone("example.org");
    }));
    assert_eq!(
        client
            .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(control.rrset(REC, "A").is_none());
}

/// A record-level change batch is sent once whatever happens: a 5xx, a rate limit (429 or
/// Route 53's 400 `Throttling`) and a 401 are the operation's error.
#[tokio::test]
async fn route53_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let cases: [(Fault, ErrorKind); 4] = [
        (Fault::on("POST", CHANGE).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", CHANGE).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", CHANGE).status(401), ErrorKind::Auth),
        (
            Fault::on("POST", CHANGE).respond(400, error_body("Throttling", "Rate exceeded")),
            ErrorKind::RateLimited,
        ),
    ];
    for (fault, kind) in cases {
        for existing in [false, true] {
            mock.control().delete_rrset(REC, "A");
            if existing {
                mock.control()
                    .insert_rrset(ZID, REC, "A", 60, &["192.0.2.1"]);
            }
            for op in ["set", "delete"] {
                if op == "delete" && !existing {
                    continue;
                }
                mock.faults().push(fault.clone());
                let before = writes(&mock);
                let e = if op == "set" {
                    client
                        .set_rrset(
                            &zone(),
                            &rrset(REC, RecordType::A, None, &["192.0.2.2"]),
                            Expect::Any,
                        )
                        .await
                        .unwrap_err()
                } else {
                    client
                        .delete_rrset(&zone(), &dn(REC), RecordType::A, Expect::Any)
                        .await
                        .unwrap_err()
                };
                assert_eq!(e.kind(), kind, "{op} {existing}: {e:?}");
                assert_eq!(writes(&mock), before + 1, "{op} {existing}: {kind:?}");
            }
        }
    }
    // A throttled read is retried.
    mock.faults().push(
        Fault::on("GET", RRSETS)
            .times(2)
            .respond(400, error_body("Throttling", "Rate exceeded")),
    );
    assert!(
        client
            .get_rrset(&zone(), &dn(REC), RecordType::A)
            .await
            .unwrap()
            .is_some()
    );
}

// ---- SOA and the apex NS rrset (design section 3.10) -------------------------------------------

/// The SOA the standard seed gives every zone, as the mock holds it.
const SEED_SOA: &str = "ns-1.awsdns-00.test. hostmaster.awsdns.test. 1 7200 900 1209600 86400";

/// The SOA fields of [`SEED_SOA`] with its TTL, 900.
fn seed_soa() -> SoaFields {
    let data = RecordData::parse(RecordType::SOA, SEED_SOA).unwrap();
    SoaFields::of(
        &Soa::from_data(&data).unwrap(),
        Some(RrsetTtl::from_secs(900).unwrap()),
    )
}

/// The SOA value the mock holds for `example.org.`, and its TTL.
fn mock_soa(mock: &Route53Mock) -> (u64, Vec<String>) {
    let set = mock
        .control()
        .rrsets()
        .into_iter()
        .find(|r| r.zone_id == ZID && r.name == "example.org." && r.rtype == "SOA")
        .unwrap();
    (set.ttl, set.values)
}

/// `get_soa` reports the seven fields and the TTL of the SOA record set with one read; a zone
/// without an SOA record set, or with one the client cannot read, is `Protocol`.
#[tokio::test]
async fn route53_get_soa() {
    let (mock, client) = setup().await;
    assert_eq!(client.get_soa(&zone()).await.unwrap(), seed_soa());
    assert_eq!(mock.log().count(Some("GET"), RRSETS), 1);
    assert_eq!(writes(&mock), 0);
    let request = &mock.log().matching(Some("GET"), RRSETS)[0];
    let query = request.query.clone().unwrap_or_default();
    assert!(query.contains("type=SOA"), "{query}");

    mock.control()
        .insert_rrset(ZID, "example.org", "SOA", 900, &["not an soa"]);
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    mock.control().delete_rrset("example.org", "SOA");
    let e = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert_eq!(writes(&mock), 0);
}

/// Each offered field is changed by one batch that deletes the SOA record set as read and
/// creates the new one; the other fields and the serial as read are written back; a repeat is
/// `Unchanged` without a write.
#[tokio::test]
async fn route53_update_soa_fields() {
    let (mock, client) = setup().await;
    let caps = ProviderId::Route53.meta().capabilities;
    let updates = [
        (
            SoaField::Rname,
            SoaFields {
                rname: Some(TargetName::parse("dns-admin.example.org.").unwrap()),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Serial,
            SoaFields {
                serial: Some(2_026_120_901),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Refresh,
            SoaFields {
                refresh: Some(3600),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Retry,
            SoaFields {
                retry: Some(600),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Expire,
            SoaFields {
                expire: Some(604_800),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Minimum,
            SoaFields {
                minimum: Some(300),
                ..SoaFields::default()
            },
        ),
        (
            SoaField::Ttl,
            SoaFields {
                ttl: Some(RrsetTtl::from_secs(60).unwrap()),
                ..SoaFields::default()
            },
        ),
    ];
    assert_eq!(
        updates.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        caps.soa_fields
    );
    let mut expected = seed_soa();
    for (field, update) in &updates {
        let (old_ttl, old_values) = mock_soa(&mock);
        let before = writes(&mock);
        assert_eq!(
            client.update_soa(&zone(), update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        assert_eq!(writes(&mock), before + 1, "{field}");
        expected = SoaFields {
            mname: update.mname.clone().or(expected.mname),
            rname: update.rname.clone().or(expected.rname),
            serial: update.serial.or(expected.serial),
            refresh: update.refresh.or(expected.refresh),
            retry: update.retry.or(expected.retry),
            expire: update.expire.or(expected.expire),
            minimum: update.minimum.or(expected.minimum),
            ttl: update.ttl.or(expected.ttl),
        };
        assert_eq!(client.get_soa(&zone()).await.unwrap(), expected, "{field}");
        let batch = mock.control().batches().pop().unwrap();
        let delete = format!(
            "<Action>DELETE</Action><ResourceRecordSet><Name>example.org.</Name><Type>SOA</Type>\
             <TTL>{old_ttl}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value>",
            old_values[0]
        );
        assert!(batch.contains(&delete), "{field}: {batch}");
        let (new_ttl, new_values) = mock_soa(&mock);
        let create = format!(
            "<Action>CREATE</Action><ResourceRecordSet><Name>example.org.</Name><Type>SOA</Type>\
             <TTL>{new_ttl}</TTL><ResourceRecords><ResourceRecord><Value>{}</Value>",
            new_values[0]
        );
        assert!(batch.contains(&create), "{field}: {batch}");
        assert_eq!(
            client.update_soa(&zone(), update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(writes(&mock), before + 1, "{field}");
    }
    assert_eq!(
        mock_soa(&mock),
        (
            60,
            vec![
                "ns-1.awsdns-00.test. dns-admin.example.org. 2026120901 3600 600 604800 300".into()
            ]
        )
    );
    // Several fields in one update: one batch.
    let before = writes(&mock);
    let both = SoaFields {
        refresh: Some(7200),
        minimum: Some(60),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &both).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), before + 1);
    // Another writer changed the SOA between the read and the write: the batch's `DELETE` fails,
    // and the update runs once more from a fresh read.
    let control = mock.control().clone();
    mock.faults().push(Fault::on("POST", CHANGE).run(move || {
        control.insert_rrset(
            ZID,
            "example.org",
            "SOA",
            60,
            &["ns-1.awsdns-00.test. other.example.org. 2026120902 7200 600 604800 60"],
        );
    }));
    let retry = SoaFields {
        retry: Some(1200),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &retry).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        mock_soa(&mock).1,
        ["ns-1.awsdns-00.test. other.example.org. 2026120902 7200 1200 604800 60"]
    );
}

/// What `update_soa` refuses: an unoffered field, an empty update, the provider's default as
/// the TTL, an RNAME that needs an escape and a TTL outside the range before any request; a
/// serial that does not follow the one read after the read, with nothing written.
#[tokio::test]
async fn route53_update_soa_refusals() {
    let (mock, client) = setup().await;
    let mname = SoaFields {
        mname: Some(TargetName::parse("ns.example.net.").unwrap()),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &mname).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(
        e.unsupported_part(),
        Some(OperationPart::SoaField(SoaField::Mname))
    );
    for (what, update) in [
        ("empty", SoaFields::default()),
        (
            "the provider's default",
            SoaFields {
                ttl: Some(RrsetTtl::ProviderDefault),
                ..SoaFields::default()
            },
        ),
        (
            "an escaped RNAME",
            SoaFields {
                rname: Some(TargetName::parse("first\\.last.example.org.").unwrap()),
                ..SoaFields::default()
            },
        ),
    ] {
        let e = client.update_soa(&zone(), &update).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{what}: {e:?}");
    }
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());
    // The serial: smaller is refused after the read, equal is no change.
    let smaller = SoaFields {
        serial: Some(0),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &smaller).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    let equal = SoaFields {
        serial: Some(1),
        ..SoaFields::default()
    };
    assert_eq!(
        client.update_soa(&zone(), &equal).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(writes(&mock), 0);
    assert_eq!(mock_soa(&mock).1, [SEED_SOA]);
}

/// A batch the provider answers as applied while the SOA keeps its old value is found by the
/// read after the write: `Rejected`, which may have been applied.
#[tokio::test]
async fn route53_update_soa_read_back() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", CHANGE).respond(
        200,
        format!(
            "<?xml version=\"1.0\"?>\n<ChangeResourceRecordSetsResponse xmlns=\"{XMLNS}\">\
             <ChangeInfo><Id>/change/CIGNORED</Id><Status>INSYNC</Status>\
             <SubmittedAt>2026-01-01T00:00:00.000Z</SubmittedAt></ChangeInfo>\
             </ChangeResourceRecordSetsResponse>"
        ),
    ));
    let update = SoaFields {
        minimum: Some(300),
        ..SoaFields::default()
    };
    let e = client.update_soa(&zone(), &update).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    assert_eq!(writes(&mock), 1);
    assert_eq!(mock_soa(&mock).1, [SEED_SOA]);
}

/// The NS rrset at the apex is replaced under `Expect::Matches` only, by one batch that deletes
/// the set as read and creates the new one; `Any`, `Absent` and a delete are refused before any
/// request, and an expectation that does not hold writes nothing.
#[tokio::test]
async fn route53_apex_ns_replace() {
    let (mock, client) = setup().await;
    let original = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let wanted = rrset(
        "example.org",
        RecordType::NS,
        None,
        &[
            "ns-1.awsdns-00.test.",
            "ns-2.awsdns-00.test.",
            "ns-zw.example.net.",
        ],
    );
    mock.log().clear();
    for expect in [Expect::Any, Expect::Absent] {
        let e = client
            .set_rrset(&zone(), &wanted, expect)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    }
    let e = client
        .delete_rrset(&zone(), &zone(), RecordType::NS, Expect::Matches(&original))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    assert!(mock.log().is_empty(), "{:?}", mock.log().entries());

    let e = client
        .set_rrset(&zone(), &wanted, Expect::Matches(&wanted))
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::PreconditionFailed, "{e:?}");
    assert_eq!(writes(&mock), 0);

    assert_eq!(
        client
            .set_rrset(&zone(), &wanted, Expect::Matches(&original))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), 1);
    let batch = mock.control().batches().pop().unwrap();
    assert!(
        batch.contains(
            "<Action>DELETE</Action><ResourceRecordSet><Name>example.org.</Name><Type>NS</Type>\
             <TTL>172800</TTL>"
        ),
        "{batch}"
    );
    assert!(
        batch.contains(
            "<Action>CREATE</Action><ResourceRecordSet><Name>example.org.</Name><Type>NS</Type>\
             <TTL>172800</TTL>"
        ),
        "{batch}"
    );
    let read = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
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
    assert_eq!(
        client
            .set_rrset(&zone(), &original, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(writes(&mock), 2);
    let back = client
        .get_rrset(&zone(), &zone(), RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, original);
}

/// The steps of the apex test against the mock (`common::apex::twin`), and the restore of the
/// live test after a body that stopped half-way.
#[tokio::test]
async fn route53_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    let log = mock.log().clone();
    common::apex::twin(&client, &zone(), move || log.len()).await;
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------

/// The connection check and the listings; writes nothing (`common::live::read_only`).
///
/// About 3 requests (more for a zone listing of several pages), a few seconds (an estimate: no
/// run exists). It writes and leaves nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_read_only() {
    common::live::read_only(ProviderId::Route53).await;
}

/// The apex test in the throwaway zone the maintainer names in `ZONEWRIGHT_LIVE_ROUTE53_APEX_ZONE`
/// (`common::live::apex`): refused when it equals, contains or lies within the zone of the series,
/// or when the public DNS delegates it; the steps of `common::apex::apex_steps`; everything they
/// changed put back afterwards, also when the body failed. The SOA fields RNAME, the serial,
/// REFRESH, RETRY, EXPIRE, MINIMUM and the TTL, and the apex NS rrset; whether Route 53 takes a
/// `DELETE` of the SOA as read and a `CREATE` of the new one in one change batch is what the first
/// run shows (design section 3.7). No run exists: about 40 requests, a few minutes for the changes
/// to become `INSYNC` (an estimate).
///
/// After a rate refusal nothing more is sent, the cleanup included (`TESTING_PROVIDERS.md`, section
/// 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_apex() {
    common::live::apex(ProviderId::Route53).await;
}

/// A zone the account does not hold, an AAAA and an NS set, the bounds of the TTL, 0 and
/// 2147483647 (`common::live::probes`). It asks no name server: what it writes is asked by
/// `live_route53_assumptions`.
///
/// About 25 requests; every write waits until its change is `INSYNC`, which Route 53 reaches
/// within about a minute, so a run takes a few minutes (an estimate: no run exists). Everything
/// it created is deleted afterwards by name and type, also when a step failed.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_probes() {
    common::live::probes(ProviderId::Route53).await;
}

/// The smallest TTL the client accepts (`ResourceRecordSet.TTL`, 0 to 2147483647): every set
/// of the live tests that changes is written with it.
const LIVE_TTL: u32 = 0;

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with (60, the client's default, when they have none).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_ROUTE53_SETTINGS")).unwrap();
    let secs = match settings.get("ttl") {
        None | Some(serde_json::Value::Null) => 60,
        Some(serde_json::Value::String(text)) => text.parse().unwrap(),
        Some(other) => u32::try_from(other.as_u64().expect("a numeric ttl")).unwrap(),
    };
    RrsetTtl::from_secs(secs).unwrap()
}

/// Adds and removes two TXT values at a generated name `_zw-live-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_ROUTE53_ZONE`: `add_txt_value` answers `Created` (the set is created with
/// the TTL 0, the smallest the client accepts), `Appended` and `AlreadyPresent`;
/// `remove_txt_value` answers `Removed`, `NotPresent` and `RrsetDeleted`. Every write goes
/// through `common::live::settle_value`.
///
/// Requests: a zone lookup, then per operation a read of the TXT set, a change batch and the
/// polls of its change (`GetChange`) until it is `INSYNC`; about 25 in all. Name servers: after
/// the adds, `Dns::Exact` with both values; after the removals, `Dns::Exact` with none. Each wait
/// is at most the provider's propagation timeout (120 s); the client has waited for `INSYNC`
/// before, so they are expected to answer at once. Duration: about 5 minutes, most of it the
/// waits for `INSYNC` (an estimate: no run exists).
///
/// It leaves nothing behind: the cleanup removes exactly the two values it added, also when the
/// body failed. Not applicable: nothing. Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ProviderId::Route53);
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
            let ttl = Some(RrsetTtl::from_secs(LIVE_TTL).unwrap());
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
            let read = client
                .get_rrset(&zone, &name, RecordType::TXT)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(read.ttl(), ttl, "{read:?}");
            // What the API accepted is what the zone's name servers serve.
            common::live::dns(
                ProviderId::Route53,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(values.iter().map(|v| v.to_data().unwrap()).collect()),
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
                ProviderId::Route53,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Exact(Vec::new()),
            )
            .await;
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

/// A record-level round trip of an A set at a generated name `zw-live-<16 hex digits>` in the
/// zone `ZONEWRIGHT_LIVE_ROUTE53_ZONE`: created with `Expect::Absent` (two members, TTL 0, the
/// smallest the client accepts), read back, listed, replaced under `Expect::Matches` by a set
/// without a TTL that keeps one member and loses the other (the TTL 0 stays), written again
/// unchanged with no change batch, its TTL alone changed to 60, and deleted under
/// `Expect::Matches`, followed by a read that finds nothing. Every write goes through
/// `common::live::settle`, `settle_set` or `settle_delete`.
///
/// Requests: per write a read, a change batch (`DELETE` of the set as read and `CREATE` of the
/// new one) and the polls of its change until it is `INSYNC`; with the reads and the listing
/// about 25. Name servers (`Dns::Exact`): after the create; after the replacement and the change
/// of the TTL, once; after the delete, the empty set. Each wait is at most 120 s, the provider's
/// propagation timeout. Duration: about 5 minutes, most of it the waits for `INSYNC` (an
/// estimate: no run exists).
///
/// It leaves nothing behind: the cleanup deletes the A set at the name, which only this test
/// wrote, also when the body failed. Not applicable: nothing. Not covered: nothing.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ProviderId::Route53);
    let tag = common::live::random_u64();
    let name = zone.prepend(&format!("zw-live-{tag:016x}")).unwrap();
    let set = |ttl: Option<u32>, texts: &[&str]| {
        RrSet::new(
            name.clone(),
            RecordType::A,
            ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
            texts.iter().map(|t| rd(RecordType::A, t)),
        )
        .unwrap()
    };
    let first = set(Some(LIVE_TTL), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let replaced = second.clone().with_ttl(first.ttl());
    let third = set(Some(60), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let log = common::live::log();
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ProviderId::Route53,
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
            assert_eq!(
                client.get_rrset(&zone, &name, RecordType::A).await.unwrap(),
                Some(replaced.clone())
            );
            let mark = log.mark();
            assert_eq!(
                common::live::settle_set(
                    TEST,
                    "unchanged repeat",
                    &client,
                    &zone,
                    &replaced,
                    SetOutcome::Unchanged,
                    || client.set_rrset(&zone, &replaced, Expect::Any),
                )
                .await
                .unwrap(),
                SetOutcome::Unchanged
            );
            let sent = log.since(mark);
            assert!(sent.iter().all(|s| s.method == "GET"), "{sent:?}");
            assert_eq!(
                common::live::settle(
                    TEST,
                    "change of the TTL",
                    &client,
                    &zone,
                    &name,
                    RecordType::A,
                    |read: Option<&RrSet>| read == Some(&third),
                    SetOutcome::Replaced,
                    || client.set_rrset(&zone, &third, Expect::Any),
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
                    || client.delete_rrset(&zone, &name, RecordType::A, Expect::Matches(&third)),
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

    // Cleanup: the A set at the generated name, which nothing but this test wrote.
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

/// What a request path calls, without the identifiers in it (zone, change): the change batch,
/// a look at a change, the rrset listing (also the read of one set), a hosted zone, or the
/// zone listing.
fn live_call(path: &str) -> &'static str {
    if path.contains("/change/") {
        "status"
    } else if path.ends_with("/rrset/") {
        "change"
    } else if path.ends_with("/rrset") {
        "rrsets"
    } else if path.contains("/hostedzone/") {
        "zone"
    } else {
        "zones"
    }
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

    /// Method, call (see [`live_call`]) and status of every request since `mark`.
    fn since(&self, mark: usize) -> Vec<(String, &'static str, Option<u16>)> {
        match self {
            Requests::Live => common::live::log()
                .since(mark)
                .into_iter()
                .map(|s| (s.method, live_call(&s.path), s.status))
                .collect(),
            Requests::Mock(log) => log
                .entries()
                .into_iter()
                .skip(mark)
                .map(|r| (r.method.to_string(), live_call(&r.path), r.status))
                .collect(),
        }
    }

    /// Method, call and status of every request since `mark`, as one line of the run's record.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = self
            .since(mark)
            .into_iter()
            .map(|(method, call, status)| match status {
                Some(status) => format!("{method} {call} {status}"),
                None => format!("{method} {call} no answer"),
            })
            .collect();
        format!("[{}]", sent.join(", "))
    }

    /// The number of requests since `mark` whose call is `call`.
    fn count(&self, mark: usize, call: &str) -> usize {
        self.since(mark)
            .iter()
            .filter(|(_, c, _)| *c == call)
            .count()
    }

    /// The number of requests since `mark`.
    fn total(&self, mark: usize) -> usize {
        self.since(mark).len()
    }

    /// True when a request since `mark` was a write: the client writes only with a change
    /// batch, its one `POST`.
    fn wrote(&self, mark: usize) -> bool {
        self.since(mark)
            .iter()
            .any(|(method, _, _)| method == "POST")
    }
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
            ProviderId::Route53,
            &zone,
            &name,
            rtype,
            Dns::Exact(expected),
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

/// What a live test that collects its findings met: the steps that did not hold, and the
/// questions to the name servers that failed.
#[derive(Default)]
struct LiveFindings {
    failed: Vec<String>,
    dns_failures: usize,
    /// Ask the name servers; false in the twin, which prints every question as not asked.
    dns: bool,
}

// The output of a live run is its record.
#[allow(clippy::print_stderr)]
impl LiveFindings {
    /// Name-server questions that may fail before the rest are not asked: each failed one waits
    /// for the whole propagation timeout (`TESTING_PROVIDERS.md`, section 5, item 10).
    const DNS_FAILURES: usize = 2;

    /// Records `what` when `ok` is false; returns `ok`.
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// Asks every name server for `name` and `rtype` (`Dns::Exact(expected)`, an empty list: the
    /// set is gone) and records a failure. An NS set below the zone is a delegation, which a name
    /// server answers with a referral: printed as not applicable. After two failed questions the
    /// rest are printed as not asked.
    async fn served(
        &mut self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expected: Vec<RecordData>,
        when: &str,
    ) {
        if rtype == RecordType::NS && name != zone {
            eprintln!(
                "live: assumptions: NOT APPLICABLE: the name servers' answer for {name} {rtype} \
                 {when}: a delegation is answered with a referral; read through the API only"
            );
            return;
        }
        if !self.dns {
            eprintln!(
                "live: dns: NOT ASKED for {name} {rtype} {when} (run without the name servers)"
            );
            return;
        }
        if self.dns_failures >= Self::DNS_FAILURES {
            eprintln!(
                "live: dns: NOT ASKED for {name} {rtype} {when} (two waits of this test failed)"
            );
            return;
        }
        if !live_served(zone, name, rtype, expected).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve {name} {rtype} {when}"),
            );
        }
    }
}

/// The TTL every set of the assumptions but one is written with: the smallest the client
/// accepts, see the documentation of `live_route53_assumptions`.
const PLAN_TTL: u32 = LIVE_TTL;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 60;

/// A set of the assumptions of these records.
fn plan_records(
    name: DomainName,
    rtype: RecordType,
    ttl: Option<u32>,
    records: Vec<RecordData>,
) -> RrSet {
    RrSet::new(
        name,
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        records,
    )
    .unwrap()
}

/// A set of the assumptions of the records in these texts.
fn plan_set(name: DomainName, rtype: RecordType, ttl: Option<u32>, texts: &[String]) -> RrSet {
    plan_records(
        name,
        rtype,
        ttl,
        texts.iter().map(|t| rd(rtype, t)).collect(),
    )
}

fn plan_strings(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|t| (*t).to_owned()).collect()
}

/// A TXT set of the assumptions, with [`PLAN_TTL`].
fn plan_txt_set(name: DomainName, values: &[Txt]) -> RrSet {
    plan_records(
        name,
        RecordType::TXT,
        Some(PLAN_TTL),
        values.iter().map(|v| v.to_data().unwrap()).collect(),
    )
}

/// DS data: key tag, algorithm, digest type and digest (RFC 4034, section 5.1).
fn ds_data(tag: u16, algorithm: u8, digest_type: u8, digest: &[u8]) -> RecordData {
    let mut wire = tag.to_be_bytes().to_vec();
    wire.extend([algorithm, digest_type]);
    wire.extend_from_slice(digest);
    RecordData::from_wire(ds(), &wire).unwrap()
}

/// NAPTR data: order, preference, flags, service, regexp and replacement (`.` for none; RFC
/// 3403, section 4.1).
fn naptr_data(order: u16, preference: u16, strings: [&str; 3], replacement: &str) -> RecordData {
    let mut wire = order.to_be_bytes().to_vec();
    wire.extend(preference.to_be_bytes());
    for string in strings
        .into_iter()
        .chain(replacement.split('.').filter(|label| !label.is_empty()))
    {
        wire.push(u8::try_from(string.len()).unwrap());
        wire.extend_from_slice(string.as_bytes());
    }
    wire.push(0);
    RecordData::from_wire(naptr(), &wire).unwrap()
}

/// SPF data of these character-strings (RFC 7208, section 3.3).
fn spf_data(strings: &[&str]) -> RecordData {
    let mut wire = Vec::new();
    for string in strings {
        wire.push(u8::try_from(string.len()).unwrap());
        wire.extend_from_slice(string.as_bytes());
    }
    RecordData::from_wire(spf(), &wire).unwrap()
}

/// What `live_route53_assumptions` and its twin write, under one generated label
/// `<prefix>-<16 hex digits>` and a second one for the experiment.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    host: DomainName,
    txt_name: DomainName,
    /// The name of the TXT value operations of item 8.
    value_name: DomainName,
    race_name: DomainName,
    /// The name of the refusals of item 7, which must write nothing; never in the cleanup list.
    refused_name: DomainName,
    /// The TTL a set written without one must get: the `ttl` of the settings.
    setting_ttl: RrsetTtl,
    sets: Vec<RrSet>,
    /// The DS set at a name that is not a delegation (item 10), an observation.
    ds_alone: RrSet,
    /// The NS set at a wildcard, which the API documents as refused (item 10).
    wildcard_ns: RrSet,
    experiment: [RrSet; 2],
    writable: Vec<RecordType>,
    /// Every name and type a run may write at, for the announcement and the cleanup.
    created: Vec<(DomainName, RecordType)>,
}

impl Plan {
    #[allow(clippy::too_many_lines)] // Reason: the table of what the run writes.
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let capabilities = ProviderId::Route53.meta().capabilities;
        let zone = zone.clone();
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = plan_set;
        let records = plan_records;
        let strings = plan_strings;
        let txt_set = plan_txt_set;
        let host = owner("host");
        let (h, z) = (host.to_string(), zone.to_string());
        let ttl = Some(PLAN_TTL);
        // The experiment of item 11, under a label of its own.
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.30"]),
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.31"]),
            ),
        ];
        // Every class of TXT value `set_rrset` writes (`content.rs`): plain; spaces and `;`; a
        // double quote inside (`\"`); wrapped in double quotes; text outside ASCII (octal
        // escapes); exactly 255 octets; more than 255 (cut into strings of 255).
        let txt_values = [
            txt(&format!("zw-live-{tag}-plain")),
            txt(&format!("v=zw-live{tag}; k=rsa; p=abc")),
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
            txt(&format!("\"zw-live-{tag}-in-quotes\"")),
            txt(&format!("zw-live-{tag}-caf\u{e9}-\u{44e}\u{43d}\u{438}")),
            txt(&"z".repeat(255)),
            txt(&format!("zw-live-{tag}-{}", "y".repeat(300))),
        ];
        let txt_name = owner("txt");
        let sha256 = [0xab_u8; 32];
        let sha384 = [0xcd_u8; 48];
        let sets: Vec<RrSet> = vec![
            // The address of the name the targets inside the zone point at; written first.
            set(
                host.clone(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.1", "192.0.2.2"]),
            ),
            set(owner("*"), RecordType::A, ttl, &strings(&["192.0.2.20"])),
            set(
                owner("v6"),
                RecordType::AAAA,
                ttl,
                &strings(&["2001:db8::10", "2001:db8::11"]),
            ),
            // The one set without a TTL: the `ttl` of the client's settings.
            set(
                owner("v6-default"),
                RecordType::AAAA,
                None,
                &strings(&["2001:db8::20"]),
            ),
            set(
                base.clone(),
                RecordType::CAA,
                ttl,
                &strings(&[
                    "0 issue \"ca.example.net\"",
                    "0 issuewild \"ca.example.net\"",
                ]),
            ),
            set(
                owner("caa-iodef"),
                RecordType::CAA,
                ttl,
                &strings(&["0 iodef \"mailto:security@example.net\""]),
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                ttl,
                &strings(&["128 issue \"ca.example.net\""]),
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                ttl,
                &strings(&["target.example.net."]),
            ),
            set(
                owner("alias-in"),
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&h),
            ),
            set(
                owner("alias-apex"),
                RecordType::CNAME,
                ttl,
                std::slice::from_ref(&z),
            ),
            // A delegation, with its DS set next to it: a DS set belongs at a delegation.
            set(
                owner("sub"),
                RecordType::NS,
                ttl,
                &[h.clone(), "ns.zw-live.example.net.".to_owned()],
            ),
            records(
                owner("sub"),
                ds(),
                ttl,
                vec![
                    ds_data(12345, 13, 2, &sha256),
                    ds_data(23456, 14, 4, &sha384),
                ],
            ),
            set(
                owner("sub-apex"),
                RecordType::NS,
                ttl,
                std::slice::from_ref(&z),
            ),
            set(
                owner("https"),
                RecordType::HTTPS,
                ttl,
                &[
                    "1 . alpn=h3,h2 port=8443".to_owned(),
                    format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    "3 svc.example.net. alpn=h2".to_owned(),
                    format!("4 {z} alpn=h2"),
                ],
            ),
            set(
                owner("mx"),
                RecordType::MX,
                ttl,
                &[format!("10 {h}"), "20 mx.example.net.".to_owned()],
            ),
            set(owner("mx-apex"), RecordType::MX, ttl, &[format!("10 {z}")]),
            records(
                owner("naptr"),
                naptr(),
                ttl,
                vec![
                    naptr_data(
                        100,
                        10,
                        ["u", "E2U+sip", "!^\\+(.*)$!sip:\\1@example.net!"],
                        ".",
                    ),
                    naptr_data(100, 20, ["s", "SIP+D2U", ""], "sip.example.net."),
                    naptr_data(100, 30, ["a", "", ""], &h),
                    naptr_data(100, 40, ["s", "SIP+D2T", ""], &z),
                ],
            ),
            set(
                owner("ptr"),
                RecordType::PTR,
                ttl,
                &[h.clone(), "ptr.example.net.".to_owned()],
            ),
            set(
                owner("ptr-apex"),
                RecordType::PTR,
                ttl,
                std::slice::from_ref(&z),
            ),
            records(
                owner("spf"),
                spf(),
                ttl,
                vec![
                    spf_data(&["v=spf1 -all"]),
                    spf_data(&["v=spf1 include:example.net", " -all"]),
                ],
            ),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                ttl,
                &[
                    format!("10 20 5060 {h}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                ttl,
                &[format!("10 20 5060 {z}")],
            ),
            set(
                owner("sshfp"),
                RecordType::SSHFP,
                ttl,
                &[
                    "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49".to_owned(),
                    format!("4 2 {}", "ab".repeat(32)),
                ],
            ),
            set(
                owner("svcb"),
                RecordType::SVCB,
                ttl,
                &[
                    "1 svc.example.net. port=8443".to_owned(),
                    format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                    format!("3 {z} mandatory=alpn alpn=h2"),
                ],
            ),
            set(
                owner("_443._tcp"),
                RecordType::TLSA,
                ttl,
                &[
                    "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                        .to_owned(),
                    format!("2 0 1 {tag}"),
                ],
            ),
            txt_set(txt_name.clone(), &txt_values),
            txt_set(
                owner("txt-spaces"),
                &[
                    txt(&format!(" zw-live-{tag} leading and trailing ")),
                    txt(&format!("zw-live-{tag}  two  spaces")),
                ],
            ),
            // 255 octets of which 200 are outside ASCII: one string of 855 characters in the
            // API's octal escapes. The client assumes an escape counts as one character towards
            // the 255 of a string (`content.rs`, `MAX_STRING`): item 10.
            txt_set(
                owner("txt-octal"),
                &[Txt::new(
                    [
                        "\u{e9}".repeat(100).into_bytes(),
                        format!("{tag}{}", "o".repeat(39)).into_bytes(),
                    ]
                    .concat(),
                )
                .unwrap()],
            ),
        ];
        let ds_alone = records(
            owner("ds-alone"),
            ds(),
            ttl,
            vec![ds_data(34567, 13, 2, &sha256)],
        );
        let wildcard_ns = set(
            owner("*.nsw"),
            RecordType::NS,
            ttl,
            &strings(&["ns.zw-live.example.net."]),
        );
        // Every type the capabilities say the client writes has a set.
        let zonewright::TypeSet::Listed(types) = capabilities.record_types else {
            panic!("the client's record types are not a list");
        };
        let writable: Vec<RecordType> = types
            .iter()
            .copied()
            .filter(|t| capabilities.can_write(*t))
            .collect();
        for rtype in &writable {
            assert!(
                sets.iter().any(|s| s.rtype() == *rtype),
                "no set of type {rtype}"
            );
        }
        for s in &sets {
            assert!(capabilities.can_write(s.rtype()), "{}", s.rtype());
            assert!(s.name() != &zone, "a set at the zone itself");
        }
        let mut created: Vec<(DomainName, RecordType)> =
            sets.iter().map(|s| (s.name().clone(), s.rtype())).collect();
        let value_name = owner("txt-values");
        let race_name = owner("txt-race");
        let refused_name = owner("refused");
        created.push((value_name.clone(), RecordType::TXT));
        created.push((race_name.clone(), RecordType::TXT));
        for extra in [&ds_alone, &wildcard_ns] {
            created.push((extra.name().clone(), extra.rtype()));
        }
        created.extend(experiment.iter().map(|s| (s.name().clone(), s.rtype())));
        Plan {
            zone,
            base,
            tag,
            host,
            txt_name,
            value_name,
            race_name,
            refused_name,
            setting_ttl,
            sets,
            ds_alone,
            wildcard_ns,
            experiment,
            writable,
            created,
        }
    }

    /// The labels the plan writes under: every name it writes is within one of them.
    fn labels(&self) -> Vec<DomainName> {
        let [first, _] = &self.experiment;
        vec![self.base.clone(), first.name().parent().unwrap()]
    }
}

/// The clients of a run: two of different contexts (so with name locks of their own), and one
/// whose settings name an access key ID that does not exist (item 10).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    unknown_key: Arc<AnyProvider>,
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_route53_assumptions` against the live API and by
/// `route53_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not
/// hold. `dns` asks the zone's name servers; without it every question is printed as not asked.
/// The documentation of the live test says what each item does.
// The output of a run is its record.
#[allow(clippy::print_stderr, clippy::too_many_lines)]
async fn assumptions_steps(
    plan: Plan,
    clients: Clients,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    const TTL: u32 = PLAN_TTL;
    const RAISED_TTL: u32 = PLAN_RAISED_TTL;
    let Clients {
        client,
        other,
        unknown_key,
    } = clients;
    let Plan {
        zone,
        base,
        tag,
        host,
        txt_name,
        value_name,
        race_name,
        refused_name,
        setting_ttl,
        sets,
        ds_alone,
        wildcard_ns,
        experiment,
        writable,
        created: _,
    } = plan;
    let start = requests.mark();
    let set = plan_set;
    let strings = plan_strings;
    let txt_set = plan_txt_set;
    let ttl = Some(TTL);
    let (h, z) = (host.to_string(), zone.to_string());
    let propagation = ProviderId::Route53
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    // What did not meet the client's assumption; the run goes on.
    let mut findings = LiveFindings {
        dns,
        ..LiveFindings::default()
    };
    let named = |what: &str| {
        if what.is_empty() {
            base.clone()
        } else {
            what.rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        }
    };
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await.unwrap();
    assert!(
        report.credentials_verified && report.zones[0].found,
        "{report:?}"
    );
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
    findings.note(
        matches!(&soa, Ok(Some(soa)) if soa.records().iter().all(RecordData::is_canonical)),
        format!("the zone's SOA cannot be read as canonical data: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        findings.note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        // An observation (`TESTING_PROVIDERS.md`, section 5, item 5): one look.
        eprintln!("live: {TEST}: observe the zone's NS rrset at the name servers");
        observe(
            dns,
            &zone,
            &zone,
            RecordType::NS,
            apex_ns.records().to_vec(),
            Duration::from_secs(10),
        )
        .await;
    } else {
        findings.note(false, "the zone's NS rrset cannot be read".to_owned());
    }

    // 2. Every set: created, read back equal and canonical, unchanged on a repeat.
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
        if !findings.note(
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
        findings.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        if let Ok(Some(read)) = &read {
            let expected = set.ttl().unwrap_or(setting_ttl);
            findings.note(
                read.ttl() == Some(expected),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {expected:?}",
                    set.ttl(),
                    read.ttl()
                ),
            );
        }
        // What is in the zone now, with the TTL it was read with.
        written.push(match &read {
            Ok(Some(read)) if equal => read.clone(),
            _ => set.clone(),
        });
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
        findings.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged: {repeat:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a set with the provider's default TTL: the client offers \
         none (ProviderDefaultTtl::Absent); a set without a TTL gets the TTL of its settings"
    );

    // 3. The listing of the zone.
    let mark = requests.mark();
    let listing = client.list_rrsets(&zone).await;
    eprintln!(
        "live: {TEST}: the listing: {:?} in {} listing requests, sent {}",
        listing
            .as_ref()
            .map(|l| (l.rrsets.len(), l.skipped.len()))
            .map_err(ToString::to_string),
        requests.count(mark, "rrsets"),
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
                findings.note(
                    below.contains(&set),
                    format!(
                        "{} {} is not in the listing as written, with its TTL",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            findings.note(
                below.len() == written.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written",
                    below.len(),
                    written.len()
                ),
            );
        }
        Err(e) => {
            findings.note(false, format!("the listing failed: {e:?}"));
        }
    }

    // 4. The name servers.
    for set in &written {
        findings
            .served(
                &zone,
                set.name(),
                set.rtype(),
                set.records().to_vec(),
                "as written",
            )
            .await;
    }

    // 5. Replacements that keep the TTL, each read back and asked at the name servers. The
    // sets as they are now are in `written`; a replacement that held takes the place of its set.
    let position = |written: &[RrSet], name: &DomainName, rtype: RecordType| {
        written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
    };
    let sha256 = [0xab_u8; 32];
    let mut changed_txt: Vec<RecordData> = sets
        .iter()
        .find(|s| s.name() == &txt_name && s.rtype() == RecordType::TXT)
        .map(|s| s.records().to_vec())
        .unwrap_or_default();
    if let Some(first) = changed_txt.first_mut() {
        *first = txt(&format!("zw-live-{tag}-plain-changed"))
            .to_data()
            .unwrap();
    }
    let mut replaced_types = Vec::new();
    for (what, rtype, after) in [
        (
            "host",
            RecordType::A,
            vec![
                rd(RecordType::A, "192.0.2.2"),
                rd(RecordType::A, "192.0.2.3"),
            ],
        ),
        (
            "v6",
            RecordType::AAAA,
            vec![
                rd(RecordType::AAAA, "2001:db8::10"),
                rd(RecordType::AAAA, "2001:db8::12"),
            ],
        ),
        (
            "",
            RecordType::CAA,
            vec![
                rd(RecordType::CAA, "0 issue \"ca.example.net\""),
                rd(RecordType::CAA, "0 issuewild \"ca2.example.net\""),
            ],
        ),
        // A target change.
        ("alias", RecordType::CNAME, vec![rd(RecordType::CNAME, &h)]),
        (
            "sub",
            ds(),
            vec![
                ds_data(12345, 13, 2, &sha256),
                ds_data(45678, 13, 2, &[0xef; 32]),
            ],
        ),
        (
            "https",
            RecordType::HTTPS,
            vec![
                rd(RecordType::HTTPS, "1 . alpn=h3,h2 port=8444"),
                rd(
                    RecordType::HTTPS,
                    &format!("2 {h} alpn=h2 ipv4hint=192.0.2.1"),
                ),
                rd(RecordType::HTTPS, "3 svc.example.net. alpn=h2"),
            ],
        ),
        // A priority alone.
        (
            "mx",
            RecordType::MX,
            vec![
                rd(RecordType::MX, &format!("30 {h}")),
                rd(RecordType::MX, "20 mx.example.net."),
            ],
        ),
        (
            "naptr",
            naptr(),
            vec![
                naptr_data(
                    100,
                    10,
                    ["u", "E2U+sip", "!^\\+(.*)$!sip:\\1@example.net!"],
                    ".",
                ),
                naptr_data(100, 25, ["s", "SIP+D2U", ""], "sip2.example.net."),
            ],
        ),
        (
            "sub",
            RecordType::NS,
            vec![
                rd(RecordType::NS, &h),
                rd(RecordType::NS, "ns2.zw-live.example.net."),
            ],
        ),
        (
            "ptr",
            RecordType::PTR,
            vec![
                rd(RecordType::PTR, &h),
                rd(RecordType::PTR, "ptr2.example.net."),
            ],
        ),
        (
            "spf",
            spf(),
            vec![
                spf_data(&["v=spf1 -all"]),
                spf_data(&["v=spf1 include:example.org -all"]),
            ],
        ),
        // A port alone.
        (
            "_svc._tcp",
            RecordType::SRV,
            vec![
                rd(RecordType::SRV, &format!("10 20 5070 {h}")),
                rd(RecordType::SRV, "20 0 5061 sip.example.net."),
            ],
        ),
        (
            "sshfp",
            RecordType::SSHFP,
            vec![
                rd(
                    RecordType::SSHFP,
                    "1 1 7491973e5f8b39d5327cd4e08bc81b05f7710b49",
                ),
                rd(RecordType::SSHFP, &format!("4 2 {}", "cd".repeat(32))),
            ],
        ),
        (
            "svcb",
            RecordType::SVCB,
            vec![
                rd(RecordType::SVCB, "1 svc.example.net. port=8443"),
                rd(
                    RecordType::SVCB,
                    &format!("5 {h} alpn=h2 ipv4hint=192.0.2.1"),
                ),
                rd(RecordType::SVCB, &format!("3 {z} mandatory=alpn alpn=h2")),
            ],
        ),
        (
            "_443._tcp",
            RecordType::TLSA,
            vec![
                rd(
                    RecordType::TLSA,
                    "3 1 1 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                ),
                rd(RecordType::TLSA, &format!("3 1 1 {tag}{tag}{tag}{tag}")),
            ],
        ),
        // One value changed.
        ("txt", RecordType::TXT, changed_txt),
    ] {
        let name = named(what);
        let Some(at) = position(&written, &name, rtype) else {
            findings.note(
                false,
                format!("{name} {rtype} was not written: no replacement"),
            );
            continue;
        };
        let after = RrSet::new(name.clone(), rtype, None, after).unwrap();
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
            && matches!(&read, Ok(Some(read)) if read.same_records(&after));
        findings.note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            findings.note(
                read.ttl() == secs(TTL),
                format!(
                    "{name} {rtype} replaced without a TTL reads {:?}, the set had {TTL}",
                    read.ttl()
                ),
            );
        }
        if !ok {
            continue;
        }
        replaced_types.push(rtype);
        if let Some(slot) = written.get_mut(at) {
            *slot = after.clone().with_ttl(secs(TTL));
        }
        findings
            .served(&zone, &name, rtype, after.records().to_vec(), "as replaced")
            .await;
    }
    for rtype in &writable {
        findings.note(
            replaced_types.contains(rtype),
            format!("no replacement of a set of type {rtype} held"),
        );
    }

    // 6. A change of the TTL alone, on one set of every type.
    let mut retuned_types = Vec::new();
    for (what, rtype) in [
        ("host", RecordType::A),
        ("v6", RecordType::AAAA),
        ("", RecordType::CAA),
        ("alias", RecordType::CNAME),
        ("sub", ds()),
        ("https", RecordType::HTTPS),
        ("mx", RecordType::MX),
        ("naptr", naptr()),
        ("sub", RecordType::NS),
        ("ptr", RecordType::PTR),
        ("spf", spf()),
        ("_svc._tcp", RecordType::SRV),
        ("sshfp", RecordType::SSHFP),
        ("svcb", RecordType::SVCB),
        ("_443._tcp", RecordType::TLSA),
        ("txt", RecordType::TXT),
    ] {
        let name = named(what);
        let Some(at) = position(&written, &name, rtype) else {
            continue;
        };
        let Some(retuned) = written
            .get(at)
            .map(|w| w.clone().with_ttl(secs(RAISED_TTL)))
        else {
            continue;
        };
        let mark = requests.mark();
        // The records stay: only a read with the new TTL shows the change applied.
        let outcome = common::live::settle(
            TEST,
            "TTL change",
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
            "live: {TEST}: TTL alone on {name} {rtype}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        let read = client.get_rrset(&zone, &name, rtype).await;
        eprintln!("live: {TEST}: after the TTL change {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read == &retuned);
        findings.note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if !ok {
            continue;
        }
        retuned_types.push(rtype);
        if let Some(slot) = written.get_mut(at) {
            *slot = retuned.clone();
        }
        findings
            .served(
                &zone,
                &name,
                rtype,
                retuned.records().to_vec(),
                "after the TTL change",
            )
            .await;
    }
    for rtype in &writable {
        findings.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the client offers no provider default (ProviderDefaultTtl::Absent)"
    );

    // 7. What the client refuses before any write.
    let outside = DomainName::parse(&format!("zw-live-{tag}.invalid")).unwrap();
    let addresses: Vec<String> = (0..=255)
        .map(|n| format!("192.0.2.{n}"))
        .chain((0..145).map(|n| format!("198.51.100.{n}")))
        .collect();
    let big_values: Vec<Txt> = (b'a'..=b'i')
        .map(|c| Txt::new(vec![c; 3900]).unwrap())
        .collect();
    for (what, refused) in [
        (
            "a name outside the zone",
            set(
                outside.clone(),
                RecordType::A,
                ttl,
                &strings(&["192.0.2.1"]),
            ),
        ),
        (
            "a TXT value with a backslash (no encoding the documentation establishes)",
            txt_set(
                refused_name.clone(),
                &[txt(&format!("zw-live-{tag}-back\\slash"))],
            ),
        ),
        (
            "a CAA value with a double quote (it needs a backslash escape)",
            set(
                refused_name.clone(),
                RecordType::CAA,
                ttl,
                &strings(&["0 issue \"ca.example.net; account=\\\"zw\\\"\""]),
            ),
        ),
        (
            "an HTTPS set with SvcPriority 40000 (Route 53 takes 0 to 32767)",
            set(
                refused_name.clone(),
                RecordType::HTTPS,
                ttl,
                &strings(&["40000 . alpn=h2"]),
            ),
        ),
        (
            "an SVCB set with a keyNNNNN parameter (Route 53 does not support the form)",
            set(
                refused_name.clone(),
                RecordType::SVCB,
                ttl,
                &strings(&["1 . key65000=abc"]),
            ),
        ),
        (
            "a NAPTR replacement with `_` (the page allows a-z, 0-9 and -)",
            plan_records(
                refused_name.clone(),
                naptr(),
                ttl,
                vec![naptr_data(
                    10,
                    20,
                    ["s", "SIP+D2U", ""],
                    "_sip._udp.example.net.",
                )],
            ),
        ),
        (
            "an A set of 401 records (400 per set)",
            set(refused_name.clone(), RecordType::A, ttl, &addresses),
        ),
        (
            "a TXT value over 4000 characters",
            txt_set(refused_name.clone(), &[Txt::new(vec![b'x'; 4001]).unwrap()]),
        ),
        (
            "a TXT set over the 32000 characters of a change batch",
            txt_set(refused_name.clone(), &big_values),
        ),
        (
            "an SOA set (read only)",
            set(
                refused_name.clone(),
                RecordType::SOA,
                ttl,
                &strings(&["ns1.example.net. hostmaster.example.net. 1 7200 900 1209600 86400"]),
            ),
        ),
        (
            "a DNAME set (a type the client does not write)",
            set(
                refused_name.clone(),
                RecordType::DNAME,
                ttl,
                &strings(&["target.example.net."]),
            ),
        ),
    ] {
        let mark = requests.mark();
        let outcome = client.set_rrset(&zone, &refused, Expect::Any).await;
        eprintln!(
            "live: {TEST}: refuse {what}: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput
                    | ErrorKind::UnsupportedRecordType
                    | ErrorKind::NameOutsideZone
            )) && !requests.wrote(mark),
            format!("{what} was not refused before a write: {outcome:?}"),
        );
    }
    for (what, name, value) in [
        (
            "a name outside the zone",
            outside.clone(),
            txt(&format!("zw-live-{tag}-outside")),
        ),
        (
            "a value with a space",
            refused_name.clone(),
            txt(&format!("zw-live {tag}")),
        ),
        (
            "a value with a double quote",
            refused_name.clone(),
            txt(&format!("zw-live-{tag}-\"q\"")),
        ),
        (
            "a value with a backslash",
            refused_name.clone(),
            txt(&format!("zw-live-{tag}-back\\slash")),
        ),
        (
            "a value outside ASCII",
            refused_name.clone(),
            txt(&format!("zw-live-{tag}-caf\u{e9}")),
        ),
        (
            "a value of 256 octets",
            refused_name.clone(),
            txt(&"w".repeat(256)),
        ),
    ] {
        let mark = requests.mark();
        let outcome = client.add_txt_value(&zone, &name, &value, secs(TTL)).await;
        eprintln!(
            "live: {TEST}: refuse {what} through add_txt_value: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if matches!(
                e.kind(),
                ErrorKind::InvalidInput | ErrorKind::NameOutsideZone
            )) && !requests.wrote(mark),
            format!("add_txt_value did not refuse {what} before a write: {outcome:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL below or above the bounds: the client's bounds, 0 \
         and 2147483647, are those of the record model, which holds no other TTL"
    );

    // 8. TXT value operations. Four plain values one by one at a name of their own.
    {
        let values: Vec<Txt> = (1..=4)
            .map(|n| txt(&format!("zw-live-{tag}-value-{n}")))
            .collect();
        let data: Vec<RecordData> = values.iter().map(|v| v.to_data().unwrap()).collect();
        let mut added_all = true;
        for (index, value) in values.iter().enumerate() {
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
                || client.add_txt_value(&zone, &value_name, value, secs(TTL)),
            )
            .await;
            let mark = requests.mark();
            let again = common::live::settle_value(
                TEST,
                "repeated add",
                &client,
                &zone,
                &value_name,
                value,
                true,
                AddOutcome::AlreadyPresent,
                || client.add_txt_value(&zone, &value_name, value, secs(TTL)),
            )
            .await;
            eprintln!(
                "live: {TEST}: add value {index} at {value_name}: {added:?}, again {again:?}"
            );
            let ok = matches!(&added, Ok(outcome) if *outcome == expected)
                && matches!(again, Ok(AddOutcome::AlreadyPresent))
                && !requests.wrote(mark);
            added_all &= findings.note(
                ok,
                format!("add value {index} at {value_name}: {added:?}, {again:?}"),
            );
            if !ok {
                break;
            }
            findings
                .served(
                    &zone,
                    &value_name,
                    RecordType::TXT,
                    data[..=index].to_vec(),
                    &format!("after the add of value {index}"),
                )
                .await;
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        findings.note(
            !added_all
                || matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                        && data.iter().all(|d| read.contains(d))
                        && read.ttl() == secs(TTL)),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all {
            for (index, value) in values.iter().enumerate() {
                let expected = if index + 1 == values.len() {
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
                eprintln!("live: {TEST}: remove value {index} at {value_name}: {removed:?}");
                if !findings.note(
                    matches!(&removed, Ok(outcome) if *outcome == expected),
                    format!("remove value {index} at {value_name}: {removed:?}"),
                ) {
                    break;
                }
                findings
                    .served(
                        &zone,
                        &value_name,
                        RecordType::TXT,
                        data[index + 1..].to_vec(),
                        &format!("after the removal of value {index}"),
                    )
                    .await;
            }
        }
    }
    // A value joins the set the record level wrote, and leaves it.
    if let Some(txt_now) = position(&written, &txt_name, RecordType::TXT)
        .and_then(|at| written.get(at))
        .cloned()
    {
        let joined = txt(&format!("zw-live-{tag}-joined"));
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
        findings.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with_joined = txt_now.records().to_vec();
        with_joined.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        let ok = matches!(&read, Ok(Some(read))
                if read.records().len() == with_joined.len()
                    && with_joined.iter().all(|r| read.contains(r))
                    && read.ttl() == txt_now.ttl());
        findings.note(
            ok,
            "the TXT set does not hold its values and the added one, with its TTL".to_owned(),
        );
        if ok {
            findings
                .served(
                    &zone,
                    &txt_name,
                    RecordType::TXT,
                    with_joined,
                    "with the added value",
                )
                .await;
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
        findings.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        let ok = matches!(&read, Ok(Some(read)) if read == &txt_now);
        findings.note(ok, format!("after the removal the TXT set reads {read:?}"));
        if ok {
            findings
                .served(
                    &zone,
                    &txt_name,
                    RecordType::TXT,
                    txt_now.records().to_vec(),
                    "after the value left",
                )
                .await;
        }
    }
    // Two clients of different contexts add the same value to a fresh name at once. Where both
    // read "no set", the API refuses the second `CREATE` (`InvalidChangeBatch`), the client reads
    // again, and finds the value: `AlreadyPresent`.
    {
        let value = txt(&format!("zw-live-{tag}-race"));
        let mark = requests.mark();
        let (a, b) = tokio::join!(
            common::live::settle_value(
                TEST,
                "racing add",
                &client,
                &zone,
                &race_name,
                &value,
                true,
                AddOutcome::Created,
                || client.add_txt_value(&zone, &race_name, &value, secs(TTL))
            ),
            common::live::settle_value(
                TEST,
                "racing add",
                &other,
                &zone,
                &race_name,
                &value,
                true,
                AddOutcome::Created,
                || other.add_txt_value(&zone, &race_name, &value, secs(TTL))
            ),
        );
        eprintln!(
            "live: {TEST}: two clients add the same value at {race_name} at once: {a:?} and \
             {b:?}, sent {}",
            requests.sent(mark)
        );
        findings.note(
            matches!(
                (&a, &b),
                (Ok(AddOutcome::Created), Ok(AddOutcome::AlreadyPresent))
                    | (Ok(AddOutcome::AlreadyPresent), Ok(AddOutcome::Created))
            ),
            format!("two adds of the same value at once: {a:?} and {b:?}"),
        );
        let data = vec![value.to_data().unwrap()];
        let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: {race_name} TXT reads {read:?} (one copy expected)");
        let ok = matches!(&read, Ok(Some(read)) if read.records() == data.as_slice());
        findings.note(ok, format!("{race_name} TXT reads {read:?}"));
        if ok {
            findings
                .served(&zone, &race_name, RecordType::TXT, data, "after the race")
                .await;
        }
        let removed = common::live::settle_value(
            TEST,
            "removal",
            &client,
            &zone,
            &race_name,
            &value,
            false,
            RemoveOutcome::RrsetDeleted,
            || client.remove_txt_value(&zone, &race_name, &value),
        )
        .await;
        findings.note(
            matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
            format!("the value removed from {race_name}: {removed:?}"),
        );
        findings
            .served(
                &zone,
                &race_name,
                RecordType::TXT,
                Vec::new(),
                "after its removal",
            )
            .await;
    }

    // 9. Deletes in the reverse order of the creates (the DS set before the NS set of its
    // delegation), and a read at once after each.
    let mut deleted = Vec::new();
    for set in written.iter().rev() {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if name == &txt_name && rtype == RecordType::TXT {
            // Two clients that do not share a lock: both read the set and send its `DELETE`;
            // the API refuses the slower one, whose new read finds the set gone.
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
            findings.note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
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
            findings.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        findings.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if done {
            deleted.push((name.clone(), rtype));
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");
    for (name, rtype) in &deleted {
        findings
            .served(&zone, name, *rtype, Vec::new(), "after its delete")
            .await;
    }

    // 10. The assumptions of the client's comments (`TESTING_PROVIDERS.md`, section 2.1, item 4).
    // `content.rs`, `MAX_STRING`: an octal escape counts as one character towards the 255 of a
    // string. Shown by the set `txt-octal` of item 2, whose one string is 855 characters long.
    eprintln!(
        "live: {TEST}: an octal escape counts as one octet of a string: the set {} of item 2",
        named("txt-octal")
    );
    // `api.rs`, `AUTH_CODES` and `aws_error`: the code of a refused access key is read from the
    // `Code` element of the answer and is one of the codes the client takes for `Auth`; a code
    // the client does not know would make it `Forbidden`.
    {
        let mark = requests.mark();
        let outcome = unknown_key.check([&zone]).await;
        eprintln!(
            "live: {TEST}: the check with an access key ID that does not exist: {:?}, sent {}",
            outcome.as_ref().map_err(|e| (e.kind(), e.to_string())),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Auth),
            format!("an unknown access key ID is not refused as Auth: {outcome:?}"),
        );
    }
    // `api.rs`, `invalid_change_batch`: a batch the API refuses as a whole is answered with the
    // root element `InvalidChangeBatch` (or its code), which the client reports as `Rejected`
    // with that code after a read that finds the set unchanged. An NS set at a wildcard is
    // refused (API reference, `ResourceRecordSet`, `Name`: "You can't use the * wildcard for
    // resource records sets that have a type of NS").
    {
        let (name, rtype) = (wildcard_ns.name(), wildcard_ns.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "create",
            &client,
            &zone,
            &wildcard_ns,
            SetOutcome::Created,
            || client.set_rrset(&zone, &wildcard_ns, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: an NS set at the wildcard {name}: {:?}, code {:?}, sent {}",
            outcome.as_ref().map_err(|e| (e.kind(), e.to_string())),
            outcome
                .as_ref()
                .err()
                .and_then(Error::provider_code)
                .map(|c| c.as_str().to_owned()),
            requests.sent(mark)
        );
        findings.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected
                && e.provider_code().map(|c| c.as_str()) == Some("InvalidChangeBatch")),
            format!("an NS set at a wildcard is not Rejected with InvalidChangeBatch: {outcome:?}"),
        );
        let read = client.get_rrset(&zone, name, rtype).await;
        if !findings.note(
            matches!(read, Ok(None)),
            format!("after the refused NS set at a wildcard {name} {rtype} reads {read:?}"),
        ) && matches!(read, Ok(Some(_)))
        {
            let removed = common::live::settle_delete(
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
            eprintln!("live: {TEST}: the NS set at the wildcard deleted: {removed:?}");
        }
    }
    // `api.rs`, `CHANGE_PREFIX`: the change ID of an accepted batch is looked at with `GetChange`
    // after its prefix is removed. Every write of the run that waited for `INSYNC` shows it; a
    // look that is refused would have failed its write.
    {
        let looks = requests
            .since(start)
            .into_iter()
            .filter(|(_, call, _)| *call == "status")
            .collect::<Vec<_>>();
        eprintln!(
            "live: {TEST}: {} looks at a change (GetChange), {} of them not answered 200",
            looks.len(),
            looks.iter().filter(|(_, _, s)| *s != Some(200)).count()
        );
        if looks.is_empty() {
            eprintln!(
                "live: {TEST}: NOT COVERED: the change ID's prefix: every batch was answered \
                 INSYNC at once, so no change was looked at"
            );
        }
        findings.note(
            looks.iter().all(|(_, _, status)| *status == Some(200)),
            "a look at a change was not answered 200".to_owned(),
        );
    }
    // A DS set at a name that is not a delegation: an observation. The client does not refuse
    // it; the API may (a DS set states the key of a delegated zone, RFC 4034, section 5). What
    // the API answered and, where it took the set, what it serves are printed; the set is
    // deleted at once.
    {
        let (name, rtype) = (ds_alone.name(), ds_alone.rtype());
        let mark = requests.mark();
        let outcome = common::live::settle_set(
            TEST,
            "create",
            &client,
            &zone,
            &ds_alone,
            SetOutcome::Created,
            || client.set_rrset(&zone, &ds_alone, Expect::Absent),
        )
        .await;
        eprintln!(
            "live: {TEST}: observation: a DS set at {name}, not a delegation: {:?}, sent {}",
            outcome.as_ref().map_err(|e| (e.kind(), e.to_string())),
            requests.sent(mark)
        );
        if matches!(outcome, Ok(SetOutcome::Created)) {
            let read = client.get_rrset(&zone, name, rtype).await;
            eprintln!("live: {TEST}: observation: the DS set at {name} reads {read:?}");
            observe(
                dns,
                &zone,
                name,
                rtype,
                ds_alone.records().to_vec(),
                Duration::from_secs(30),
            )
            .await;
        }
        let removed = common::live::settle_delete(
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
        eprintln!("live: {TEST}: observation: the DS set at {name} deleted: {removed:?}");
        findings.note(
            matches!(
                removed,
                Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent)
            ),
            format!("the DS set at {name} could not be deleted: {removed:?}"),
        );
    }
    eprintln!(
        "live: {TEST}: {} requests so far, {} of them looks at a change",
        requests.total(start),
        requests.count(start, "status")
    );

    // 11. The experiment: only what the API answers can fail the test here.
    {
        let [asked_first, wildcard] = &experiment;
        let name = asked_first.name();
        eprintln!("live: {TEST}: experiment: {name} A asked for before it exists");
        observe(
            dns,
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
            findings.note(
                matches!(outcome, Ok(SetOutcome::Created)),
                format!("experiment: create {} A: {outcome:?}", set.name()),
            );
        }
        eprintln!("live: {TEST}: experiment: {name} A, asked for before it existed");
        observe(
            dns,
            &zone,
            name,
            RecordType::A,
            asked_first.records().to_vec(),
            propagation,
        )
        .await;
        let name = wildcard.name();
        eprintln!("live: {TEST}: experiment: {name} A, never asked for, next to the name that was");
        observe(
            dns,
            &zone,
            name,
            RecordType::A,
            wildcard.records().to_vec(),
            propagation,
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
            findings.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("experiment: delete {} A: {outcome:?}", set.name()),
            );
        }
    }
    eprintln!(
        "live: {TEST}: {} requests in the run, {} of them looks at a change",
        requests.total(start),
        requests.count(start, "status")
    );
    findings.failed
}

/// The settings of the live tests with an access key ID that does not exist: the client signs
/// with the secret as before, and the API cannot find the key.
fn live_settings_with_unknown_key() -> String {
    let mut settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_ROUTE53_SETTINGS")).unwrap();
    let key = format!(
        "AKIAZWLIVE{:010X}",
        common::live::random_u64() & 0xff_ffff_ffff
    );
    settings["access_key_id"] = serde_json::Value::String(key);
    settings.to_string()
}

/// Exercises what the client assumes and the provider's documentation does not show
/// (`TESTING_PROVIDERS.md`, section 6), in the zone `ZONEWRIGHT_LIVE_ROUTE53_ZONE` under one
/// generated label `<ZONEWRIGHT_LIVE_ROUTE53_PREFIX>-<16 hex digits>`; it writes nothing at the
/// zone itself. Every step prints what it met (`live: assumptions: ...`), a step that does not
/// meet what the client assumes is noted and the run goes on, and the test fails at its end with
/// the list: one run shows everything.
///
/// Every set but one is written with the TTL 0, the smallest the client accepts
/// (`ResourceRecordSet.TTL`, 0 to 2147483647), so that no name server may serve a changed or
/// deleted set from a cache; the changes of the TTL alone raise it to 60.
///
/// 1. The zone itself, read only: the SOA and the NS rrset through `get_rrset`, and the NS
///    rrset at the name servers as an observation (one look, printed, cannot fail). Nothing
///    below the label is asked for at the name servers before it exists.
/// 2. One rrset or more of every type the capabilities say the client writes (A, AAAA, CAA,
///    CNAME, DS, HTTPS, MX, NAPTR, NS, PTR, SPF, SRV, SSHFP, SVCB, TLSA, TXT), each created with
///    `Expect::Absent`, read back equal and canonical with `get_rrset` with the TTL it was
///    written with, and `Unchanged` without a change batch when set again:
///    - names: the label itself (CAA), names below it, a wildcard, `_svc._tcp` and `_443._tcp`;
///    - two members or more in a set of every type that takes several (A, AAAA, CAA, DS, HTTPS,
///      MX, NAPTR, NS, PTR, SPF, SRV, SSHFP, SVCB, TLSA, TXT);
///    - host targets (CNAME, HTTPS, MX, NS, PTR, SRV, SVCB, and the NAPTR replacement) outside
///      the zone, inside it (`host`, given an address first) and the zone itself;
///    - CAA with the tags `issue`, `issuewild` and `iodef` and the flags 0 and 128; the DS set
///      at the name of the NS delegation `sub`, where a DS set belongs; SPF with a value of two
///      strings; NAPTR with a regexp holding backslashes;
///    - TXT: every class `set_rrset` writes (plain; spaces and `;`; a double quote inside;
///      wrapped in double quotes; text outside ASCII; exactly 255 octets; more than 255), and,
///      in sets of their own, a space at the start and at the end, two spaces in a row, and 255
///      octets of which 200 are outside ASCII;
///    - the TTL: explicit on every set but one AAAA set, which must read with the `ttl` of the
///      client's settings (60 by default). The client offers no provider default
///      (`ProviderDefaultTtl::Absent`): printed as not applicable.
/// 3. `list_rrsets` holds every one of those sets with the same records and TTL, and nothing
///    else under the label; what it skipped is printed, with the number of listing requests.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name; the NS sets below the zone are delegations, read through
///    the API only, with a printed line.
/// 5. Replacements that keep the TTL, one for every writable type: A and AAAA sets that keep one
///    member and lose another, a CNAME target, a CAA value, a DS member, an HTTPS set that loses
///    a member and changes a port, an MX priority alone, a NAPTR member, NS and PTR members, an
///    SPF value, an SRV port alone, an SSHFP and a TLSA member, an SVCB priority, and a TXT set
///    in which one value changes. Each is read back and asked at the name servers.
/// 6. A change of the TTL alone, to 60, on a set of every writable type: the values stay, and
///    the name servers serve the same set. From the provider's default and back: not
///    applicable (none offered).
/// 7. What the client refuses before any write, each `InvalidInput`, `UnsupportedRecordType` or
///    `NameOutsideZone` with no `POST` in the request log: through `set_rrset`, a name outside
///    the zone, a TXT value with a backslash, a CAA value with a double quote, an HTTPS set
///    with SvcPriority 40000, an SVCB set with a `keyNNNNN` parameter, a NAPTR replacement with
///    `_`, an A set of 401 records, a TXT value over 4000 characters, a TXT set over the 32000
///    characters of a batch, SOA (read only) and DNAME (not written); through `add_txt_value`,
///    a name outside the zone and every value that is not plain (a space, a double quote, a
///    backslash, text outside ASCII, 256 octets). A TTL outside the bounds: not applicable
///    (the bounds are those of the record model).
/// 8. TXT value operations: four plain values added one by one with `add_txt_value` at a name
///    of their own (each also answered `AlreadyPresent` without a write), each step asked at
///    the name servers, read back, and removed one by one down to the deletion of the set; a
///    value joins the set the record level wrote and leaves it, the other values and the TTL
///    staying; two clients of different contexts add the same value to a fresh name at once
///    (one creates the set, the other finds the value; one copy is read).
/// 9. Deletes in the reverse order of the creates: the TXT set by two clients of different
///    contexts at once (one may find the set gone), every other set by one with
///    `Expect::Matches`; a read at once afterwards finds nothing, and then no name server serves
///    any of them.
/// 10. The assumptions of the client's comments: an octal escape counts as one octet of a
///     string (the set `txt-octal` of item 2); a check with an access key ID that does not exist
///     is `Auth` (`AUTH_CODES`, and the `Code` element of an error answer); an NS set at a
///     wildcard, which the API documents as refused, is `Rejected` with the code
///     `InvalidChangeBatch` and nothing written (the shape of that answer); every look at a
///     change (`GetChange`, with the change ID's prefix removed) is answered 200. An
///     observation: a DS set at a name that is not a delegation, which the client sends and the
///     API may refuse; the answer is printed and the set, if written, is deleted at once.
///
/// Not applicable: the name servers' answer for an NS set below the zone (a referral, not the
/// set); a set with the provider's default TTL and a change from it (the client offers none);
/// a TTL outside the bounds (the bounds are those of the record model).
///
/// Not covered, because one ordinary account or the client cannot show it: the reading of a `\`
/// before a character that is not a digit (`content.rs`, `quoted`: only read, the client never
/// writes it; a value another writer stored would show it); the codes `ExpiredToken` and
/// `MissingAuthenticationToken` (temporary credentials that expire during a run; the client
/// always signs) and `RequestExpired` and `RequestTimeTooSkewed` (a clock more than 5 minutes
/// off); a listing of more than one page (300 rrsets, more than a run writes; P5); a rate-limit
/// answer (Quotas: five requests a second per account; the client has no pacing, P6 decides);
/// the write at the zone apex the record layer refuses (the apex NS set): never sent at a live
/// zone, by the safety rule against writes at an apex, and covered by the mock-backed tests.
///
/// 11. Last, an experiment that only prints and cannot fail the test, under a second generated
///     label of its own: the name servers are asked for an A set at `asked-first` before it
///     exists; then it and a wildcard next to it are created, and each is waited for at the name
///     servers for up to 120 s, the propagation timeout, with the time every server took printed
///     (`live: observe: ...`); both are deleted and their removal is not waited for.
///
/// About 550 requests, the looks at the changes (`GetChange`, every 2 s by default) among them,
/// and 110 questions to the name servers. Every one of about 120 writes waits until its change
/// is `INSYNC`, which Route 53 documents as reached within about 60 seconds, so the run may take
/// one to two hours (an estimate: no run exists). Everything it created is deleted afterwards
/// by name and type in the reverse order of the writes, also when a step failed; it touches
/// nothing else and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_route53_assumptions() {
    const TEST: &str = "assumptions";
    let id = ProviderId::Route53;
    let (client, zone) = common::live::client(id);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(id);
    let unknown_key = Arc::new(
        AnyProvider::from_json(
            id,
            &live_settings_with_unknown_key(),
            &SecretString::from(common::live::env("ZONEWRIGHT_LIVE_ROUTE53_CREDENTIALS")),
            &Context::new(zonewright::ContextOptions::default()).unwrap(),
        )
        .unwrap(),
    );
    let prefix = common::live::env("ZONEWRIGHT_LIVE_ROUTE53_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_setting_ttl());
    let created = plan.created.clone();
    common::live::announce(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
    );
    let body = tokio::spawn(assumptions_steps(
        plan,
        Clients {
            client: client.clone(),
            other,
            unknown_key,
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

    // Cleanup: every name and type the test may have written at, all below its own random
    // labels, in the reverse order of the writes (a DS set before the NS set of its name).
    let mut left = Vec::new();
    for (name, rtype) in created.iter().rev() {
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

/// The twin of `live_route53_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers, in the public zone `example.org.` of
/// the standard seed, which holds the SOA and NS sets a new hosted zone has. Every item holds,
/// and after the cleanup no rrset is left under the labels.
#[tokio::test]
async fn route53_assumptions_steps_hold_against_the_mock() {
    let mock = Route53Mock::start(Seed::standard()).await;
    let settings = |key: &str| {
        serde_json::json!({
            "access_key_id": key,
            "base_url": mock.base_url(),
            "change_poll_ms": 250,
        })
        .to_string()
    };
    let build = |key: &str, ctx: &Context| {
        Arc::new(
            AnyProvider::from_json(
                ProviderId::Route53,
                &settings(key),
                &SecretString::from(serde_json::json!({ "secret_access_key": SECRET }).to_string()),
                ctx,
            )
            .unwrap(),
        )
    };
    let client = build(ACCESS_KEY, &context());
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(60).unwrap());
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(ACCESS_KEY, &context()),
            unknown_key: build("AKIAZWLIVE0000000000", &context()),
        },
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    for (name, rtype) in plan.created.iter().rev() {
        client
            .delete_rrset(&zone(), name, *rtype, Expect::Any)
            .await
            .unwrap();
    }
    let labels = plan.labels();
    let left: Vec<_> = mock
        .control()
        .rrsets()
        .into_iter()
        .filter(|r| labels.iter().any(|label| dn(&r.name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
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
    use super::{ZID, setup};

    /// The private zone of the standard seed with the same name as the public one.
    const PRIVATE: &str = "ZPRIVATE0000000001";

    /// A TXT value goes to DNS and away again. Of the sets the API holds, only the simple sets
    /// of the public zone are answered: not an alias set, not a routing-policy set, not a set of
    /// the private zone of the same name. An MX written through `set_rrset` is answered with its
    /// exchange fully qualified.
    #[tokio::test]
    async fn route53_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        let control = mock.control();
        control.insert_rrset(ZID, "plain.example.org", "A", 300, &["192.0.2.1"]);
        control.insert_alias(ZID, "alias.example.org", "A", "d111111abcdef8.example.net.");
        control.insert_policy_set(
            ZID,
            "weighted.example.org",
            "A",
            Some("eu"),
            "<Weight>5</Weight>",
            60,
            &["192.0.2.2"],
        );
        control.insert_rrset(PRIVATE, "inside.example.org", "A", 300, &["192.0.2.3"]);
        let mx = rd(RecordType::MX, "10 mail.example.net.");
        let set = RrSet::new(dn(ZONE), RecordType::MX, None, [mx.clone()]).unwrap();
        client
            .set_rrset(&dn(ZONE), &set, Expect::Any)
            .await
            .unwrap();
        link.settled().await;

        assert_eq!(
            values(ask(dns.addr(), "plain.example.org", RecordType::A).await),
            [rd(RecordType::A, "192.0.2.1")]
        );
        assert_eq!(values(ask(dns.addr(), ZONE, RecordType::MX).await), [mx]);
        for name in [
            "alias.example.org",
            "weighted.example.org",
            "inside.example.org",
        ] {
            let answer = ask(dns.addr(), name, RecordType::A).await;
            assert!(is_absent(&answer), "{name}: {answer:?}");
        }
        assert_eq!(link.skipped(), 0);
    }

    /// A reset returns the mock to its seed: the record written through the client is gone from
    /// the mock and from DNS, the request log and the batches are empty, and the client works
    /// again.
    #[tokio::test]
    async fn route53_reset_returns_to_the_seed() {
        let (mock, client) = setup().await;
        let seeded = mock.control().rrsets();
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
        assert!(stream.try_next().is_none());
        assert_eq!(mock.control().rrsets(), seeded);
        assert!(mock.control().batches().is_empty());
        assert!(mock.log().is_empty());
        link.settled().await;
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");

        super::add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt_values(NAME), ["after-reset"]);
    }
}
