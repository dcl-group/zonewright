//! Tests of the acme-dns client (`acme_dns`) against its mock.
#![cfg(feature = "acme_dns")]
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
use zonewright::providers::acme_dns::{AcmeDns, AcmeDnsConfig, AcmeDnsCredentials};
use zonewright::{
    AddOutcome, AnyProvider, Context, DomainName, Error, ErrorKind, Expect, Provider, ProviderId,
    RecordType, RrSet, RrsetTtl, Txt,
};
use zonewright_mock::Fault;
use zonewright_mock::acme_dns::{Account, AcmeDnsMock, Seed};
use zonewright_mock::echo::EchoServer;

use common::echo::{CANARY_KEY, CANARY_TOKEN, LogCapture, REDACTED, assert_clean, dialects};
use common::live::Dns;
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The acme-dns server's own domain: the provider's zone.
const ZONE: &str = "auth.example.org";

/// The path of the one request the API has.
const UPDATE: &str = "/update";

fn zone() -> DomainName {
    dn(ZONE)
}

/// The name of registration `i`: its `fulldomain`.
fn name(mock: &AcmeDnsMock, i: usize) -> DomainName {
    dn(&mock.control().fulldomain(i))
}

/// A value the server accepts: 43 characters of the base64url alphabet.
fn value(c: char) -> String {
    c.to_string().repeat(43)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

fn config(base_url: String) -> AcmeDnsConfig {
    AcmeDnsConfig::new(base_url)
}

fn credentials(registrations: String) -> AcmeDnsCredentials {
    AcmeDnsCredentials::new(SecretString::from(registrations))
}

fn client_in(mock: &AcmeDnsMock, ctx: &Context) -> AcmeDns {
    AcmeDns::new(
        config(mock.base_url()),
        credentials(mock.control().registrations_text()),
        ctx,
    )
    .unwrap()
}

async fn setup() -> (AcmeDnsMock, AcmeDns) {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let client = client_in(&mock, &context());
    (mock, client)
}

/// Adds `value` at the name of registration `i`.
async fn add(
    mock: &AcmeDnsMock,
    client: &impl Provider,
    i: usize,
    value: &str,
) -> Result<AddOutcome, Error> {
    client
        .add_txt_value(&zone(), &name(mock, i), &txt(value), None)
        .await
}

/// Number of update requests the mock received.
fn updates(mock: &AcmeDnsMock) -> usize {
    mock.log().count(Some("POST"), UPDATE)
}

// ---- Secrets (design section 12.2) -------------------------------------------------------------

/// Neither the client type nor the credentials type can be printed with `Display` or serialized.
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

assert_not_impl!(AcmeDns: std::fmt::Display, serde::Serialize);
assert_not_impl!(AcmeDnsCredentials: std::fmt::Display, serde::Serialize);

/// Two registrations that carry `username` and `password`. A canary is put in one field at a
/// time, so that each field is shown to be covered by the scrubber on its own.
fn registrations_with(username: &str, password: &str) -> String {
    serde_json::json!([
        {
            "username": username, "password": password,
            "subdomain": "aaaa", "fulldomain": "aaaa.auth.example.org",
        },
        {
            "username": username, "password": password,
            "subdomain": "bbbb", "fulldomain": "bbbb.auth.example.org",
        },
    ])
    .to_string()
}

/// The credential pairs of the echo tests with the canary each one is about: the user name, then
/// the key.
fn canary_pairs() -> [(String, String, &'static str); 2] {
    [
        (
            CANARY_TOKEN.into(),
            "plain-key-0123456789".into(),
            CANARY_TOKEN,
        ),
        (
            "plain-user-0123456789".into(),
            CANARY_KEY.into(),
            CANARY_KEY,
        ),
    ]
}

/// A client of the echo under the path `/case-<case>`. The context's memory of recent sends is
/// keyed by the server URL, so a URL of its own per case gives each case the empty memory a
/// context of its own would (no send suppressed or paced by an earlier case), while every case
/// shares the context's pooled connection to the one echo server.
fn echo_client(
    echo: &EchoServer,
    case: usize,
    username: &str,
    password: &str,
    ctx: &Context,
) -> AcmeDns {
    AcmeDns::new(
        config(echo.url(&format!("/case-{case}"))),
        credentials(registrations_with(username, password)),
        ctx,
    )
    .unwrap()
}

/// `check` and an update for each registration against an echo that quotes every request back:
/// no canary in any error, `ZoneCheck::detail` or `Debug`, and the write's error shows the
/// redaction.
async fn echo_round(label: &str, client: &AcmeDns, canary: &str) {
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
    for (label, name) in [
        ("first registration", "aaaa.auth.example.org"),
        ("second registration", "bbbb.auth.example.org"),
    ] {
        let result = client
            .add_txt_value(&zone(), &dn(name), &txt(&value('E')), None)
            .await;
        let text = match result {
            Ok(outcome) => panic!("{label}: the echo accepted a write: {outcome:?}"),
            Err(e) => format!("{e} | {e:?}"),
        };
        assert!(
            text.contains(REDACTED),
            "{label}: the echo did not reach the error: {text}"
        );
        texts.push(text);
    }
    for text in &texts {
        assert_clean(label, text, &[canary]);
    }
}

/// `check` and the update, for every dialect and every refusal. The update of a value is the one
/// kind of request the client makes (`check` sends nothing); the API has no token exchange and no
/// read. A 429 is not in the list: its error carries no text of the answer (its handling is in
/// `acme_dns_writes_are_sent_once`).
#[tokio::test]
async fn acme_dns_secret_echo() {
    // One server and one context for every case: each case reconfigures the server, and
    // every client reuses the context's pooled connection (see `EchoServer::reset`).
    let ctx = context();
    let echo = EchoServer::start(200).await;
    let mut case = 0;
    for dialect in dialects() {
        for status in [400, 401, 403, 404, 500] {
            let label = format!("{} {:?} {status}", dialect.name, dialect.spelling);
            for (username, password, canary) in canary_pairs() {
                echo.reset(dialect.echo(status));
                case += 1;
                let client = echo_client(&echo, case, &username, &password, &ctx);
                echo_round(&label, &client, canary).await;
                assert!(echo.api_requests() > 0, "{label}: the API was not reached");
                // The write itself reached the echo.
                let wrote = echo.log().entries().iter().any(|r| {
                    r.body_json()
                        .is_some_and(|b| b["txt"] == serde_json::json!(value('E')))
                });
                assert!(wrote, "{label}: no update with a value reached the echo");
            }
        }
    }
}

/// A `TRACE` capture over a success, a displacing send, repeated refusals and a 500: the
/// transport's events are there, and neither a credential nor a value is.
#[tokio::test(flavor = "current_thread")]
async fn acme_dns_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mut seed = Seed::standard();
    seed.any_credential_form = true;
    seed.accounts = vec![Account {
        username: CANARY_TOKEN.into(),
        password: CANARY_KEY.into(),
        subdomain: "aaaa".into(),
    }];
    let mock = AcmeDnsMock::start(seed).await;
    let client = client_in(&mock, &context());
    let name = dn(&mock.control().fulldomain(0));
    let mut texts = Vec::new();

    let values = ['A', 'B', 'C', 'D'].map(value);
    for v in &values[..3] {
        client
            .add_txt_value(&zone(), &name, &txt(v), None)
            .await
            .unwrap();
    }

    mock.faults().push(Fault::on("POST", UPDATE).status(401));
    let e = client
        .add_txt_value(&zone(), &name, &txt(&values[3]), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    mock.faults().push(Fault::on("POST", UPDATE).status(500));
    let e = client
        .add_txt_value(&zone(), &name, &txt(&values[3]), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    texts.push(format!("{e} | {e:?}"));

    let wrong = AcmeDns::new(
        config(mock.base_url()),
        credentials(
            serde_json::json!([{
                "username": CANARY_KEY, "password": CANARY_TOKEN,
                "subdomain": "aaaa", "fulldomain": mock.control().fulldomain(0),
            }])
            .to_string(),
        ),
        &context(),
    )
    .unwrap();
    let e = wrong
        .add_txt_value(&zone(), &name, &txt(&values[3]), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    texts.push(format!("{e} | {e:?} | {wrong:?} | {client:?}"));

    let entries = capture.entries();
    assert!(
        entries.iter().any(|e| e.target == "zonewright::http"),
        "the capture holds no transport event"
    );
    assert!(
        entries
            .iter()
            .any(|e| e.level == tracing::Level::WARN && e.target == "zonewright::acme_dns"),
        "the displacing send logged no warning under the documented target"
    );
    texts.push(capture.text());
    for text in &texts {
        assert_clean(
            "acme_dns logs and errors",
            text,
            &[CANARY_TOKEN, CANARY_KEY],
        );
        for v in &values {
            assert!(
                !text.contains(v.as_str()),
                "a TXT value reached a log or an error"
            );
        }
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name outside the zone is refused before any request: another zone, a name that merely ends
/// with the zone's text, and a sibling zone.
#[tokio::test]
async fn acme_dns_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let own = name(&mock, 0);
    let v = txt(&value('A'));
    let cases = [
        (zone(), dn("_acme-challenge.example.org")),
        (zone(), dn(&format!("evil{ZONE}"))),
        (zone(), dn("auth.example.org.example.net")),
        (dn("other.example.org"), own.clone()),
        (dn("example.com"), own.clone()),
    ];
    for (zone, name) in cases {
        let e = client
            .add_txt_value(&zone, &name, &v, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NameOutsideZone, "{zone} {name}: {e:?}");
    }
    assert!(mock.log().is_empty());
    assert_eq!(mock.control().stored(), 0);
}

/// A name inside the zone that is not the `fulldomain` of a configured registration is
/// `InvalidInput`, not `Config`, and nothing is sent: the base name, the challenge name itself (the
/// application forgot to follow the CNAME), a name below a `fulldomain` and a registration the
/// client was not given.
#[tokio::test]
async fn acme_dns_unregistered_name_sends_nothing() {
    let mock = AcmeDnsMock::start(Seed::numbered(3)).await;
    // The client knows the first two registrations only.
    let registrations: Vec<serde_json::Value> =
        (0..2).map(|i| mock.control().register_json(i)).collect();
    let client = AcmeDns::new(
        config(mock.base_url()),
        credentials(serde_json::Value::Array(registrations).to_string()),
        &context(),
    )
    .unwrap();
    let v = txt(&value('A'));
    let own = mock.control().fulldomain(0);
    let names = [
        dn(ZONE),
        dn(&format!("_acme-challenge.{ZONE}")),
        dn(&format!("x.{own}")),
        dn(&mock.control().fulldomain(2)),
    ];
    for name in names {
        let e = client
            .add_txt_value(&zone(), &name, &v, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{name}: {e:?}");
    }
    assert!(mock.log().is_empty());
    // The registered names work, in any letter case.
    let upper = dn(&own.to_uppercase());
    client
        .add_txt_value(&zone(), &upper, &v, None)
        .await
        .unwrap();
    assert_eq!(updates(&mock), 1);
}

/// A value the server would refuse, a requested TTL and a root or wildcard zone are refused
/// before any request.
#[tokio::test]
async fn acme_dns_invalid_input_sends_nothing() {
    let (mock, client) = setup().await;
    let own = name(&mock, 0);
    let invalid = [
        value('A')[..42].to_owned(),
        format!("{}A", value('A')),
        format!("{}+", &value('A')[..42]),
        format!("{}=", &value('A')[..42]),
        format!("{} ", &value('A')[..42]),
        format!("{}\u{e9}", &value('A')[..42]),
        "\u{e9}".repeat(43),
        String::new(),
        "x".to_owned(),
    ];
    for v in invalid {
        let Ok(v) = Txt::new(v.clone()) else {
            continue;
        };
        let e = client
            .add_txt_value(&zone(), &own, &v, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{v:?}: {e:?}");
    }
    let e = client
        .add_txt_value(
            &zone(),
            &own,
            &txt(&value('A')),
            Some(RrsetTtl::from_secs(60).unwrap()),
        )
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "{e:?}");
    for zone in [DomainName::root(), dn("*.auth.example.org")] {
        let e = client
            .add_txt_value(&zone, &own, &txt(&value('A')), None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput, "{zone}: {e:?}");
    }
    assert!(mock.log().is_empty());
    // The alphabet's edges are accepted.
    let edges = format!("{}-_09zZ", &value('A')[..37]);
    assert_eq!(
        client
            .add_txt_value(&zone(), &own, &txt(&edges), None)
            .await
            .unwrap(),
        AddOutcome::Accepted
    );
}

/// Every add is `Accepted`, and a repeat of a value this process sent writes nothing: the server
/// would store it in the other slot and displace its neighbor.
#[tokio::test]
async fn acme_dns_add_is_idempotent() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    let sub = control.subdomain(0);
    let (a, b) = (value('A'), value('B'));

    assert_eq!(
        add(&mock, &client, 0, &a).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 1);
    assert_eq!(
        add(&mock, &client, 0, &b).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 2);
    assert_eq!(control.values(&sub), [a.clone(), b.clone()]);

    // Repeats: no write, still `Accepted`, never `AlreadyPresent`.
    for v in [&a, &b, &a] {
        assert_eq!(
            add(&mock, &client, 0, v).await.unwrap(),
            AddOutcome::Accepted
        );
    }
    assert_eq!(updates(&mock), 2);
    assert_eq!(control.values(&sub), [a, b]);
}

/// The value lands in the registration whose `fulldomain` is the name, with that registration's
/// credentials and the request shape of the documentation.
#[tokio::test]
async fn acme_dns_add_writes_to_the_matching_registration() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    add(&mock, &client, 1, &value('C')).await.unwrap();
    assert_eq!(control.values(&control.subdomain(1)), [value('C')]);
    assert!(control.values(&control.subdomain(0)).is_empty());

    let request = mock.log().last().unwrap();
    assert_eq!(request.method.as_str(), "POST");
    assert_eq!(request.path, UPDATE);
    assert_eq!(request.query, None);
    let register = control.register_json(1);
    assert_eq!(request.header("x-api-user"), register["username"].as_str());
    assert_eq!(request.header("x-api-key"), register["password"].as_str());
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        request.body_json().unwrap(),
        serde_json::json!({ "subdomain": control.subdomain(1), "txt": value('C') })
    );
    // The credentials went in headers only.
    assert!(
        !request
            .body_str()
            .contains(register["password"].as_str().unwrap())
    );
}

/// The server keeps two values: a third displaces the oldest, which the memory forgets, so a
/// repeat of it is sent; and the displacement is logged at `WARN`, without the value.
#[tokio::test(flavor = "current_thread")]
async fn acme_dns_third_value_displaces_the_oldest() {
    let (capture, _guard) = LogCapture::install();
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    let sub = control.subdomain(0);
    let warnings = || {
        capture
            .entries()
            .iter()
            .filter(|e| e.level == tracing::Level::WARN && e.target.contains("acme_dns"))
            .count()
    };
    for c in ['A', 'B'] {
        add(&mock, &client, 0, &value(c)).await.unwrap();
    }
    assert_eq!(warnings(), 0, "nothing was displaced yet");
    add(&mock, &client, 0, &value('C')).await.unwrap();
    assert_eq!(control.values(&sub), [value('B'), value('C')]);
    assert_eq!(warnings(), 1);
    // `A` was displaced: the repeat sends it, and displaces `B`.
    assert_eq!(
        add(&mock, &client, 0, &value('A')).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 4);
    assert_eq!(control.values(&sub), [value('A'), value('C')]);
    assert_eq!(warnings(), 2);
    assert!(!capture.text().contains(&value('B')));
}

/// The memory belongs to the context: a client built again from it (after a settings change)
/// does not repeat a value, and a client of another context, which has no memory, does.
#[tokio::test]
async fn acme_dns_memory_belongs_to_the_context() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let first = client_in(&mock, &ctx);
    add(&mock, &first, 0, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 1);

    let rebuilt = client_in(&mock, &ctx);
    add(&mock, &rebuilt, 0, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 1, "the rebuilt client remembers");

    let foreign = client_in(&mock, &context());
    add(&mock, &foreign, 0, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 2, "another context has no memory");
}

/// A value the memory has forgotten is sent again after 15 minutes. The clock is the runtime's;
/// the test moves it while no request is in flight (a paused clock would let a request's timeout
/// run out while the runtime waits for the mock).
#[tokio::test(flavor = "current_thread")]
async fn acme_dns_memory_expires() {
    let (mock, client) = setup().await;
    add(&mock, &client, 0, &value('A')).await.unwrap();
    for (seconds, sent) in [(15 * 60 - 5, 1), (10, 2)] {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(seconds)).await;
        tokio::time::resume();
        add(&mock, &client, 0, &value('A')).await.unwrap();
        assert_eq!(updates(&mock), sent, "after {seconds} s more");
    }
}

/// The memory holds at most 1,024 names: with 1,030 registrations the least recently used name
/// is forgotten and its value is sent again, while a recently used one is not.
#[tokio::test]
async fn acme_dns_memory_is_bounded() {
    let mock = AcmeDnsMock::start(Seed::numbered(1030)).await;
    let client = client_in(&mock, &context());
    for i in 0..1030 {
        add(&mock, &client, i, &value('A')).await.unwrap();
    }
    assert_eq!(updates(&mock), 1030);
    // Names 6 to 1029 are remembered; the first six were dropped as the least recently used.
    add(&mock, &client, 1029, &value('A')).await.unwrap();
    add(&mock, &client, 6, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 1030);
    add(&mock, &client, 0, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 1031);
}

/// Two adds of one value from two clients of one context, with the first write delayed, send it
/// once: the second waits for the name's lock and then finds the value confirmed. Two adds of
/// different values both end up stored.
#[tokio::test]
async fn acme_dns_concurrent_adds_are_serialized() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let (one, two) = (client_in(&mock, &ctx), client_in(&mock, &ctx));
    let control = mock.control().clone();
    let sub = control.subdomain(0);

    mock.faults().push(
        Fault::on("POST", UPDATE)
            .delay(Duration::from_millis(300))
            .pass(),
    );
    let (va, vb, vc) = (value('A'), value('B'), value('C'));
    let (a, b) = tokio::join!(add(&mock, &one, 0, &va), add(&mock, &two, 0, &va));
    assert_eq!(a.unwrap(), AddOutcome::Accepted);
    assert_eq!(b.unwrap(), AddOutcome::Accepted);
    assert_eq!(updates(&mock), 1, "the value was sent twice");
    assert_eq!(control.values(&sub), [value('A')]);

    mock.faults().push(
        Fault::on("POST", UPDATE)
            .delay(Duration::from_millis(300))
            .pass(),
    );
    let (b, c) = tokio::join!(add(&mock, &one, 0, &vb), add(&mock, &two, 0, &vc));
    b.unwrap();
    c.unwrap();
    assert_eq!(updates(&mock), 3);
    // `A` is displaced by the second of the two, whichever it was.
    assert_eq!(control.values(&sub), [value('B'), value('C')]);
}

/// Only the operations the API has are offered; every other returns `Unsupported` before any
/// request, a removal included, however wrong its arguments are.
#[tokio::test]
async fn acme_dns_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    let own = name(&mock, 0);
    let v = txt(&value('A'));
    let set = RrSet::new(own.clone(), RecordType::TXT, None, [v.to_data().unwrap()]).unwrap();
    // A name outside the zone: the unsupported operation is reported first.
    let outside = dn("_acme-challenge.example.net");
    let errors = [
        client.list_zones().await.unwrap_err(),
        client.list_rrsets(&zone()).await.unwrap_err(),
        client
            .get_rrset(&zone(), &own, RecordType::TXT)
            .await
            .unwrap_err(),
        client
            .set_rrset(&zone(), &set, Expect::Any)
            .await
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &own, RecordType::TXT, Expect::Any)
            .await
            .unwrap_err(),
        client
            .remove_txt_value(&zone(), &own, &v)
            .await
            .unwrap_err(),
        client
            .remove_txt_value(&zone(), &outside, &v)
            .await
            .unwrap_err(),
    ];
    for e in errors {
        assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    }
    // A removal that did not happen must not look like one that did, after an add either.
    add(&mock, &client, 0, &value('A')).await.unwrap();
    let before = updates(&mock);
    let e = client
        .remove_txt_value(&zone(), &own, &v)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Unsupported, "{e:?}");
    assert_eq!(updates(&mock), before);
    assert_eq!(mock.log().len(), before);
    let caps = client.capabilities();
    assert!(caps.add_txt_value && !caps.remove_txt_value && !caps.list_zones);
}

/// The update is a write and is sent once whatever happens: a 502, a 429, a 401, a refused
/// redirect and a dropped connection are the operation's error, with exactly one request each.
#[tokio::test]
async fn acme_dns_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let a = value('A');
    let mut expected = 0;
    let faults: [(Fault, ErrorKind); 5] = [
        (Fault::on("POST", UPDATE).status(502), ErrorKind::Transient),
        (
            Fault::on("POST", UPDATE).rate_limited("1"),
            ErrorKind::RateLimited,
        ),
        (Fault::on("POST", UPDATE).status(401), ErrorKind::Auth),
        (
            Fault::on("POST", UPDATE).redirect(307, "http://127.0.0.1:9/update"),
            ErrorKind::Rejected,
        ),
        (
            Fault::on("POST", UPDATE).drop_connection(),
            ErrorKind::Transient,
        ),
    ];
    for (fault, kind) in faults {
        mock.faults().push(fault);
        let e = add(&mock, &client, 0, &a).await.unwrap_err();
        assert_eq!(e.kind(), kind, "{e:?}");
        expected += 1;
        assert_eq!(
            updates(&mock),
            expected,
            "{kind:?}: the update was repeated"
        );
        assert!(
            mock.control()
                .values(&mock.control().subdomain(0))
                .is_empty()
        );
    }
    // A write that reached the server but was answered 502: the repeat does not store the value
    // a second time next to a live neighbor.
    add(&mock, &client, 0, &value('B')).await.unwrap();
    expected += 1;
    let control = mock.control().clone();
    let (sub, d) = (control.subdomain(0), value('D'));
    mock.faults().push(
        Fault::on("POST", UPDATE)
            .run(move || control.write(&sub, &d))
            .status(502),
    );
    let e = add(&mock, &client, 0, &value('D')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    expected += 1;
    assert_eq!(
        add(&mock, &client, 0, &value('D')).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), expected, "the unknown outcome was repeated");
    assert_eq!(
        mock.control().values(&mock.control().subdomain(0)),
        [value('B'), value('D')]
    );
}

/// What a failed send says about itself (`Error::maybe_applied`). The update is the only
/// request of this client, so the answer rests on the transport alone: a server that cannot be
/// connected to and a refusal leave nothing that may have been stored; a 5xx answer and a lost
/// connection leave the outcome unknown.
#[tokio::test]
async fn acme_dns_failed_send_says_whether_it_may_have_been_stored() {
    let (mock, client) = setup().await;

    // A server that does not listen.
    let closed = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let nowhere = AcmeDns::new(
        config(format!("http://{closed}")),
        credentials(mock.control().registrations_text()),
        &context(),
    )
    .unwrap();
    let e = add(&mock, &nowhere, 0, &value('A')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // A refusal.
    mock.faults().push(Fault::on("POST", UPDATE).status(401));
    let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // A 5xx answer and a lost connection, at two names so that neither is a repeat.
    mock.faults().push(Fault::on("POST", UPDATE).status(500));
    let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    mock.faults()
        .push(Fault::on("POST", UPDATE).drop_connection());
    let e = add(&mock, &client, 1, &value('B')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
}

/// The outcome of a send is unknown (a 5xx, a lost connection) and the name has a live neighbor:
/// the repeat sends nothing, because if the server stored the value a second send would displace
/// the neighbor.
#[tokio::test]
async fn acme_dns_unknown_outcome_with_a_live_neighbor_is_not_resent() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    let sub = control.subdomain(0);
    add(&mock, &client, 0, &value('A')).await.unwrap();
    mock.faults().push(Fault::on("POST", UPDATE).status(500));
    let e = add(&mock, &client, 0, &value('B')).await.unwrap_err();
    assert!(e.is_retryable(), "{e:?}");
    assert_eq!(updates(&mock), 2);
    assert_eq!(
        add(&mock, &client, 0, &value('B')).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 2, "the uncertain value was sent again");
    assert_eq!(
        control.values(&sub),
        [value('A')],
        "the neighbor was displaced"
    );
}

/// An unknown outcome with no neighbor: the repeat sends the value; after a 2xx the next repeat
/// is silent.
#[tokio::test]
async fn acme_dns_unknown_outcome_without_a_neighbor_is_resent() {
    let (mock, client) = setup().await;
    let control = mock.control().clone();
    let sub = control.subdomain(0);
    mock.faults()
        .push(Fault::on("POST", UPDATE).drop_connection());
    let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
    assert!(e.is_retryable(), "{e:?}");
    assert_eq!(updates(&mock), 1);
    assert_eq!(
        add(&mock, &client, 0, &value('A')).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 2);
    assert_eq!(control.values(&sub), [value('A')]);
    add(&mock, &client, 0, &value('A')).await.unwrap();
    assert_eq!(updates(&mock), 2, "a confirmed value was sent again");
}

/// A definite refusal removes the value from the memory: the repeat sends it.
#[tokio::test]
async fn acme_dns_refused_update_is_forgotten() {
    let (mock, client) = setup().await;
    for status in [400, 401, 403, 429, 404] {
        mock.faults().push(Fault::on("POST", UPDATE).status(status));
        add(&mock, &client, 0, &value('A')).await.unwrap_err();
    }
    assert_eq!(updates(&mock), 5);
    assert_eq!(
        add(&mock, &client, 0, &value('A')).await.unwrap(),
        AddOutcome::Accepted
    );
    assert_eq!(updates(&mock), 6);
    assert_eq!(
        mock.control().values(&mock.control().subdomain(0)),
        [value('A')]
    );
}

/// A refused send that would have displaced the oldest value leaves that value remembered: the
/// server was not touched, so it is still in its slot.
#[tokio::test]
async fn acme_dns_refused_displacing_send_keeps_the_older_values() {
    let (mock, client) = setup().await;
    for c in ['A', 'B'] {
        add(&mock, &client, 0, &value(c)).await.unwrap();
    }
    mock.faults().push(Fault::on("POST", UPDATE).status(401));
    add(&mock, &client, 0, &value('C')).await.unwrap_err();
    assert_eq!(updates(&mock), 3);
    for c in ['A', 'B'] {
        add(&mock, &client, 0, &value(c)).await.unwrap();
    }
    assert_eq!(
        updates(&mock),
        3,
        "a value still in its slot was sent again"
    );
    assert_eq!(
        mock.control().values(&mock.control().subdomain(0)),
        [value('A'), value('B')]
    );
}

/// The server's refusals: wrong credentials are `Auth` (with no secret in the error), and the
/// other statuses map as the transport does.
#[tokio::test]
async fn acme_dns_refusals_are_classified() {
    let (mock, client) = setup().await;
    let cases = [
        (400, ErrorKind::Rejected),
        (401, ErrorKind::Auth),
        (403, ErrorKind::Forbidden),
        (404, ErrorKind::Rejected),
        (500, ErrorKind::Transient),
    ];
    for (status, kind) in cases {
        mock.faults()
            .push(Fault::on("POST", UPDATE).respond(status, r#"{"error": "injected"}"#));
        let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
        assert_eq!(e.kind(), kind, "{status}: {e:?}");
        if let Error::Rejected { status: s, .. } = e {
            assert_eq!(s, Some(status));
        }
    }
    assert_eq!(updates(&mock), cases.len());
}

/// A refusal carries the server's own code, the `error` string of its body; the kind is the
/// transport's.
#[tokio::test]
async fn acme_dns_refusal_carries_the_provider_code() {
    let (mock, client) = setup().await;
    mock.faults()
        .push(Fault::on("POST", UPDATE).respond(400, r#"{"error": "bad_txt"}"#));
    let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code().map(|c| c.as_str()), Some("bad_txt"));
    // A body without the field: no code.
    mock.faults()
        .push(Fault::on("POST", UPDATE).respond(400, r#"{"message": "bad_txt"}"#));
    let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Rejected, "{e:?}");
    assert_eq!(e.provider_code(), None);
}

/// A code that echoes a credential is not carried, and the credential appears nowhere in the
/// error. Both credentials of a registration fit the code's alphabet, so only the scrubber keeps
/// them out.
#[tokio::test]
async fn acme_dns_provider_code_never_carries_a_credential() {
    let (mock, client) = setup().await;
    let register = mock.control().register_json(0);
    for field in ["username", "password"] {
        let secret = register[field].as_str().unwrap().to_owned();
        let body = serde_json::json!({ "error": secret }).to_string();
        mock.faults()
            .push(Fault::on("POST", UPDATE).respond(400, body));
        let e = add(&mock, &client, 0, &value('A')).await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Rejected, "{field}: {e:?}");
        assert_eq!(e.provider_code(), None, "{field}");
        let text = format!("{e} | {e:?}");
        assert!(!text.contains(&secret), "{field}: {text}");
    }
}

#[tokio::test]
async fn acme_dns_bad_credentials_are_an_auth_error_without_the_secret() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let wrong = "wrong-password-value-xyz-wrong-password-";
    let mut register = mock.control().register_json(0);
    register["password"] = serde_json::json!(wrong);
    let client = AcmeDns::new(
        config(mock.base_url()),
        credentials(register.to_string()),
        &context(),
    )
    .unwrap();
    let own = dn(&mock.control().fulldomain(0));
    let e = client
        .add_txt_value(&zone(), &own, &txt(&value('A')), None)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!format!("{e} {e:?} {client:?}").contains(wrong));
    // `check` cannot tell: it sends nothing and says so.
    let before = updates(&mock);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.credentials_verified);
    assert_eq!(updates(&mock), before);
    // The refused value is not remembered as sent: the repeat goes to the server again.
    let before = updates(&mock);
    client
        .add_txt_value(&zone(), &own, &txt(&value('A')), None)
        .await
        .unwrap_err();
    assert_eq!(updates(&mock), before + 1);
}

/// `check` sends nothing, on any call, with good or bad credentials and with faults queued: the
/// only request the server authenticates is the update, which writes. It reports the credentials
/// as not verified and says so in every zone's detail; a zone is found when a registration's
/// `fulldomain` is within it.
#[tokio::test]
async fn acme_dns_check_sends_nothing() {
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", UPDATE).status(500));
    let report = client
        .check(&[zone(), dn("other.example.org")])
        .await
        .unwrap();
    assert!(!report.credentials_verified);
    assert_eq!(report.zones.len(), 2);
    assert!(report.zones[0].found);
    assert!(!report.zones[1].found);
    for zone in &report.zones {
        let detail = zone.detail.as_ref().unwrap();
        assert!(detail.as_str().contains("not tested"), "{detail:?}");
    }
    let report = client.check(&[]).await.unwrap();
    assert!(!report.credentials_verified && report.zones.is_empty());

    let mut register = mock.control().register_json(0);
    register["password"] = serde_json::json!("x".repeat(40));
    let wrong = AcmeDns::new(
        config(mock.base_url()),
        credentials(register.to_string()),
        &context(),
    )
    .unwrap();
    let report = wrong.check(&[zone()]).await.unwrap();
    assert!(!report.credentials_verified);
    assert!(mock.log().is_empty());
    assert_eq!(mock.connections(), 0);
    assert_eq!(mock.control().stored(), 0);
}

/// Sends to one name are at least a second apart, whichever client of the context makes them:
/// the server stamps its writes with whole seconds and overwrites the row with the smallest
/// stamp, so two writes within one second would leave it free to overwrite the newer value.
/// Sends to different names are not delayed, and neither is a send after a refusal.
#[tokio::test]
async fn acme_dns_sends_to_one_name_are_paced() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let (one, two) = (client_in(&mock, &ctx), client_in(&mock, &ctx));
    let control = mock.control().clone();
    let started = std::time::Instant::now();
    add(&mock, &one, 0, &value('A')).await.unwrap();
    add(&mock, &one, 1, &value('A')).await.unwrap();
    add(&mock, &two, 0, &value('B')).await.unwrap();
    add(&mock, &one, 0, &value('C')).await.unwrap();
    for i in 0..2 {
        let times = control.write_times(&control.subdomain(i));
        for pair in times.windows(2) {
            assert!(
                pair[1].duration_since(pair[0]) >= Duration::from_secs(1),
                "registration {i}: two writes {:?} apart",
                pair[1].duration_since(pair[0])
            );
        }
    }
    assert_eq!(control.write_times(&control.subdomain(0)).len(), 3);
    assert_eq!(
        control.values(&control.subdomain(0)),
        [value('B'), value('C')]
    );
    // Name 1 was written once, right after name 0: not delayed by it. Compared with the pause
    // before the second write to name 0 rather than with a fixed bound, so a loaded machine
    // does not decide the outcome: a delayed send would put `other` a pace after `first`, and
    // the second write to name 0 would then follow it at once.
    let writes = control.write_times(&control.subdomain(0));
    let (first, second) = (writes[0], writes[1]);
    let other = control.write_times(&control.subdomain(1))[0];
    assert!(
        other.duration_since(first) < second.duration_since(other),
        "name 1 written {:?} after name 0, which paused {:?} before its next write",
        other.duration_since(first),
        second.duration_since(other)
    );
    assert!(started.elapsed() >= Duration::from_secs(2));

    // A refused send wrote nothing and does not delay the next one.
    let (mock, client) = setup().await;
    mock.faults().push(Fault::on("POST", UPDATE).status(401));
    add(&mock, &client, 0, &value('A')).await.unwrap_err();
    let started = std::time::Instant::now();
    add(&mock, &client, 0, &value('A')).await.unwrap();
    let after_refusal = started.elapsed();
    // The next send to the same name is paced; the one after the refusal took far less than
    // that pause (compared, not bounded by a fixed time, so load does not decide it).
    let started = std::time::Instant::now();
    add(&mock, &client, 0, &value('B')).await.unwrap();
    let paced = started.elapsed();
    assert!(paced >= Duration::from_secs(1), "{paced:?}");
    assert!(after_refusal < paced / 2, "{after_refusal:?} vs {paced:?}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn acme_dns_from_json_builds_the_client() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let ctx = context();
    let settings = serde_json::json!({ "server_url": mock.base_url() }).to_string();
    // One registration as an object, other keys in the credentials ignored, `allowfrom` ignored.
    let client = AnyProvider::from_json(
        ProviderId::AcmeDns,
        &settings,
        &SecretString::from(
            serde_json::json!({
                "registrations": mock.control().register_json(0).to_string(),
                "other": 1,
            })
            .to_string(),
        ),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::AcmeDns);
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.credentials_verified && report.zones[0].found);
    let own = name(&mock, 0);
    assert_eq!(
        client
            .add_txt_value(&zone(), &own, &txt(&value('A')), None)
            .await
            .unwrap(),
        AddOutcome::Accepted
    );
    // The same as an array.
    let client = AnyProvider::from_json(
        ProviderId::AcmeDns,
        &settings,
        &SecretString::from(
            serde_json::json!({ "registrations": mock.control().registrations_text() }).to_string(),
        ),
        &ctx,
    )
    .unwrap();
    assert!(client.check(&[zone()]).await.unwrap().zones[0].found);
}

/// The smallest configuration the shared test support uses to build a client without a request.
#[test]
fn acme_dns_minimal_configuration_builds() {
    let registrations = serde_json::json!({
        "username": "c36f50e8-4632-4000-8000-000000000001",
        "password": "htB9mR9DYgcu9bX_afHF62erXaH2TS7bg9KWtest",
        "subdomain": "8e5700ea-a4bf-4000-8000-000000000001",
        "fulldomain": "8e5700ea-a4bf-4000-8000-000000000001.auth.example.org",
    })
    .to_string();
    let client = AnyProvider::from_json(
        ProviderId::AcmeDns,
        r#"{"server_url":"http://127.0.0.1:9"}"#,
        &SecretString::from(serde_json::json!({ "registrations": registrations }).to_string()),
        &context(),
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::AcmeDns);
    AnyProvider::from_json(
        ProviderId::AcmeDns,
        "{}",
        &SecretString::from("{}".to_owned()),
        &context(),
    )
    .unwrap_err();
}

/// A registration with every field valid, as the register call answers it.
fn registration() -> serde_json::Value {
    serde_json::json!({
        "username": "c36f50e8-4632-4000-8000-000000000001",
        "password": "htB9mR9DYgcu9bX_afHF62erXaH2TS7bg9KWtest",
        "subdomain": "8e5700ea-a4bf-4000-8000-000000000001",
        "fulldomain": "8e5700ea-a4bf-4000-8000-000000000001.auth.example.org",
        "allowfrom": [],
    })
}

/// Configuration errors are `Config`, name the key and never repeat a value.
#[test]
fn acme_dns_config_errors_name_no_value() {
    let ctx = context();
    let canary = "cfg-canary-91d2";
    let settings = || serde_json::json!({ "server_url": "http://127.0.0.1:1" });
    let with = |key: &str, value: serde_json::Value| {
        let mut r = registration();
        r[key] = value;
        r
    };
    let creds = |r: serde_json::Value| serde_json::json!({ "registrations": r.to_string() });
    let mut duplicate = vec![registration(), registration()];
    duplicate[1]["username"] = serde_json::json!(canary);
    let mut unknown = settings();
    unknown[canary] = serde_json::json!(canary);
    let cases: Vec<(serde_json::Value, serde_json::Value, &str)> = vec![
        (unknown, creds(registration()), "unknown keys"),
        (serde_json::json!({}), creds(registration()), "server_url"),
        (
            serde_json::json!({ "server_url": format!("http://example.com/{canary}") }),
            creds(registration()),
            "server_url",
        ),
        (
            serde_json::json!({ "server_url": format!("https://u:{canary}@auth.example.org") }),
            creds(registration()),
            "server_url",
        ),
        (settings(), serde_json::json!({}), "registrations"),
        (
            settings(),
            serde_json::json!({ "registrations": 5, canary: canary }),
            "registrations",
        ),
        (
            settings(),
            serde_json::json!({ "token": canary }),
            "registrations",
        ),
        (settings(), creds(serde_json::json!([])), "registrations"),
        (settings(), creds(serde_json::json!({})), "registrations"),
        (
            settings(),
            creds(serde_json::json!(canary)),
            "registrations",
        ),
        (
            settings(),
            creds(with("password", serde_json::json!(""))),
            "registrations",
        ),
        (
            settings(),
            creds(with("username", serde_json::json!(""))),
            "registrations",
        ),
        (
            settings(),
            creds(with(
                "password",
                serde_json::json!(format!("{canary}\u{1}")),
            )),
            "registrations",
        ),
        (
            settings(),
            creds(with("subdomain", serde_json::json!(format!("{canary}.x")))),
            "registrations",
        ),
        (
            settings(),
            creds(with("subdomain", serde_json::json!("-leading"))),
            "registrations",
        ),
        (
            settings(),
            creds(with("subdomain", serde_json::json!("a".repeat(64)))),
            "registrations",
        ),
        (
            settings(),
            creds(with("fulldomain", serde_json::json!(format!("{canary} x")))),
            "registrations",
        ),
        (
            settings(),
            creds(with(
                "fulldomain",
                serde_json::json!("other.auth.example.org"),
            )),
            "registrations",
        ),
        (
            settings(),
            creds(with(
                "fulldomain",
                serde_json::json!("8e5700ea-a4bf-4000-8000-000000000001"),
            )),
            "registrations",
        ),
        (
            settings(),
            creds(with(
                "fulldomain",
                serde_json::json!("8e5700ea-a4bf-4000-8000-000000000001."),
            )),
            "registrations",
        ),
        (
            settings(),
            creds(serde_json::Value::Array(duplicate)),
            "registrations",
        ),
    ];
    for (settings, credentials, key) in cases {
        let e = AnyProvider::from_json(
            ProviderId::AcmeDns,
            &settings.to_string(),
            &SecretString::from(credentials.to_string()),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Config, "{key}: {e:?}");
        let text = format!("{e} | {e:?}");
        assert!(key == "unknown keys" || text.contains(key), "{key}: {text}");
        assert!(!text.contains(canary), "{key}: {text}");
        assert!(!text.contains("htB9mR9"), "{key}: {text}");
    }
}

/// The client's `Debug` shows the settings and the registrations' public names, never a
/// credential.
#[test]
fn acme_dns_debug_shows_no_credential() {
    let client = AcmeDns::new(
        config("http://127.0.0.1:1".into()),
        credentials(registration().to_string()),
        &context(),
    )
    .unwrap();
    let text = format!("{client:?}");
    assert!(text.contains("8e5700ea-a4bf-4000-8000-000000000001.auth.example.org."));
    assert!(!text.contains("c36f50e8"));
    assert!(!text.contains("htB9mR9"));
    let c = format!("{:?}", credentials(registration().to_string()));
    assert!(!c.contains("htB9mR9") && !c.contains("c36f50e8"), "{c}");
}

/// Every key of the metadata is a key of the settings or of the credentials, and the other way
/// round; the capabilities say what the client does.
#[test]
fn acme_dns_config_keys_match_metadata() {
    let meta = ProviderId::AcmeDns.meta();
    let settings =
        serde_json::to_value(AcmeDnsConfig::new("https://auth.example.org".into())).unwrap();
    let mut settings_keys: Vec<&str> = settings
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    settings_keys.sort_unstable();
    let meta_settings: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| !f.secret)
        .map(|f| f.key)
        .collect();
    assert_eq!(settings_keys, meta_settings);
    let secret: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| f.secret)
        .map(|f| f.key)
        .collect();
    assert_eq!(secret, ["registrations"]);
    assert!(meta.fields.iter().all(|f| f.required));
    let caps = &meta.capabilities;
    assert!(caps.add_txt_value);
    assert!(!caps.remove_txt_value && !caps.list_zones);
    assert!(!caps.list_rrsets && !caps.get_rrset && !caps.set_rrset && !caps.delete_rrset);
    assert_eq!(caps.txt_values, zonewright::ValueGuarantee::Rotating);
    assert_eq!(caps.ttl, zonewright::TtlSupport::NotSettable);
    assert!(!meta.verified);
    assert_eq!(
        meta.default_propagation_timeout,
        Some(Duration::from_secs(60))
    );
}

// ---- Live (design section 12.5; TESTING_PROVIDERS.md; run only by the maintainer) --------------
//
// acme-dns binds a client to the registrations of its credentials: the only name it writes at is
// the `fulldomain` of a registration, a label the server assigned when the registration was made,
// and the only thing it writes is a TXT value of 43 characters of `A-Z a-z 0-9 - _` into one of the
// registration's two rotating slots. The API has no read and no delete. The live tests therefore
// write at the first registration of `ZONEWRIGHT_LIVE_ACME_DNS_CREDENTIALS`, which must be one set
// aside for testing (never one a certificate depends on), and leave their last two values in its
// slots. `ZONEWRIGHT_LIVE_ACME_DNS_ZONE` is the acme-dns server's own domain, the zone its name
// servers are authoritative for; the registration's `fulldomain` is directly below it.

/// The provider of the live tests.
const ID: ProviderId = ProviderId::AcmeDns;

/// Why no live test writes at a generated name (`TESTING_PROVIDERS.md`, section 4, rule 1).
const FIXED_NAME: &str = "the client writes only at the fulldomain of a configured registration, \
                          a label the server assigned at registration";

/// Why a live test removes nothing it wrote.
const NO_DELETE: &str = "the API has no delete; the values stay in the registration's two slots \
                         until later updates displace them";

/// Why the name servers are asked with `Dns::Present` and not `Dns::Exact` (`TESTING_PROVIDERS.md`,
/// section 5, item 1).
const SHARED_SET: &str = "the registration's TXT set is its two rotating slots, which every \
                          writer of the registration shares: each update displaces the oldest \
                          value";

/// Prints a NOT APPLICABLE line (`TESTING_PROVIDERS.md`, section 1).
fn not_applicable(test: &str, what: &str, reason: &str) {
    eprintln!("live: {test}: NOT APPLICABLE: {what}: {reason}");
}

/// The name the live tests write at: the `fulldomain` of the first registration in
/// `ZONEWRIGHT_LIVE_ACME_DNS_CREDENTIALS`, which must be below `zone`. Prints nothing of the
/// credentials; no error text here quotes them.
fn live_name(zone: &DomainName) -> DomainName {
    let credentials = common::live::env("ZONEWRIGHT_LIVE_ACME_DNS_CREDENTIALS");
    let registrations = serde_json::from_str::<serde_json::Value>(&credentials)
        .ok()
        .and_then(|c| c.get("registrations")?.as_str().map(str::to_owned))
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .expect("the credentials hold the registrations as JSON text");
    let first = registrations
        .as_array()
        .map_or(Some(&registrations), |all| all.first())
        .and_then(|r| r.get("fulldomain")?.as_str())
        .expect("the first registration has a fulldomain");
    let name = dn(first);
    assert!(
        name.is_within(zone) && &name != zone,
        "the first registration's fulldomain {name} is not below the zone {zone}"
    );
    name
}

/// A value the server takes, distinct per run and per `i`: 43 characters of the base64url
/// alphabet (8 + 16 + 1 + 2 + 16).
fn live_value(tag: u64, i: u8) -> Txt {
    let value = txt(&format!("zw-live-{tag:016x}-{i:02}{tag:016x}"));
    assert_eq!(value.as_bytes().len(), 43);
    value
}

/// The connection check and the listings; writes nothing (`common::live::read_only`).
///
/// `check` sends nothing at this provider: the only request the server authenticates stores a
/// value, so the report says `credentials_verified: false` and finds the zone when a configured
/// registration's `fulldomain` is within it. The zone and record listings are not offered (the
/// API has no read) and are printed as such.
///
/// No request and no name-server wait; well under a second (estimate: no run has happened).
/// Leaves nothing behind. NOT APPLICABLE: the zone listing and the record listing (the API has no
/// read), and so the count of the zone (step 3 takes it from the server's own records, which the
/// API does not show). NOT COVERED: whether the credentials are valid (`check` cannot tell; the
/// first add of `live_acme_dns_add_and_remove` shows it).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_acme_dns_read_only() {
    common::live::read_only(ID).await;
}

/// Two TXT values at the registration's `fulldomain`, the only name the client writes at.
///
/// Writes: two random values of 43 characters (`zw-live-<16 hex>-0N<16 hex>`), each with
/// `add_txt_value` without a TTL, then the first again. Requests: one `POST /update` per value,
/// answered 2xx; the repeat sends nothing (the client remembers what its context sent, and a
/// repeat would be written into the other slot) and is still `Accepted`; `remove_txt_value` of
/// each value is `Unsupported` and sends nothing. The second send waits for the client's pace
/// (sends to one name at least 1.1 s apart). Name servers: one wait after the adds, both values
/// `Dns::Present` at every server, up to the provider's propagation timeout (60 s).
///
/// About 2 requests, 1.1 s of pacing and one wait; a few seconds when the server answers at once,
/// at most about 70 s (estimate: no run has happened).
///
/// Leaves behind by design: the two values, which fill both slots of the registration (the API
/// has no delete; the next two updates displace them). The NOT APPLICABLE line of the cleanup
/// says so, and no line claims a cleanup.
///
/// NOT APPLICABLE: a generated name (the name is the registration's); the outcomes `Created`,
/// `Appended` and `AlreadyPresent` (the API has no read, so every add is `Accepted`); the
/// removals with `Removed`, `NotPresent` and `RrsetDeleted`, and the name servers after them (no
/// delete); `Dns::Exact` (the set is the registration's two rotating slots, shared with every
/// writer of the registration); the cleanup (no delete). NOT COVERED: an unknown outcome of an
/// update (a timeout or a 5xx cannot be caused on demand; it could not be settled by a read
/// either, since the API has none, and `common::live::settle_value` then reports the read's
/// `Unsupported`).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_acme_dns_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let name = live_name(&zone);
    let tag = common::live::random_u64();
    let values = [live_value(tag, 0), live_value(tag, 1)];
    not_applicable(TEST, "a generated name", FIXED_NAME);
    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name, values) =
            (client.clone(), zone.clone(), name.clone(), values.clone());
        tokio::spawn(async move {
            let log = common::live::log();
            let add = async |value: &Txt| {
                common::live::settle_value(
                    TEST,
                    "add",
                    &client,
                    &zone,
                    &name,
                    value,
                    true,
                    AddOutcome::Accepted,
                    || client.add_txt_value(&zone, &name, value, None),
                )
                .await
            };
            for value in &values {
                let mark = log.mark();
                let outcome = add(value).await;
                let sent = log.since(mark);
                eprintln!("live: {TEST}: add {value:?}: {outcome:?}, sent {sent:?}");
                assert_eq!(outcome.unwrap(), AddOutcome::Accepted);
                assert!(
                    sent.len() == 1 && sent[0].status.is_some_and(|s| (200..300).contains(&s)),
                    "{sent:?}"
                );
            }
            not_applicable(
                TEST,
                "the outcomes Created, Appended and AlreadyPresent",
                "the API has no read, so the client answers every add Accepted",
            );
            // A repeat of a value this context sent: not sent again, still `Accepted`.
            let mark = log.mark();
            let outcome = add(&values[0]).await;
            let sent = log.since(mark);
            eprintln!("live: {TEST}: the repeat of the first value: {outcome:?}, sent {sent:?}");
            assert_eq!(outcome.unwrap(), AddOutcome::Accepted);
            assert!(sent.is_empty(), "{sent:?}");
            eprintln!(
                "live: {TEST}: the name servers are asked with Dns::Present, not Exact: \
                 {SHARED_SET}"
            );
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                Dns::Present(values.iter().map(|v| v.to_data().unwrap()).collect()),
            )
            .await;
            // A removal is refused before any request.
            for value in &values {
                let mark = log.mark();
                let outcome = client.remove_txt_value(&zone, &name, value).await;
                let sent = log.since(mark);
                eprintln!("live: {TEST}: remove {value:?}: {outcome:?}, sent {sent:?}");
                assert!(
                    matches!(&outcome, Err(e) if e.kind() == ErrorKind::Unsupported),
                    "{outcome:?}"
                );
                assert!(sent.is_empty(), "{sent:?}");
            }
            not_applicable(
                TEST,
                "the removals (Removed, NotPresent, RrsetDeleted) and the name servers after them",
                "the API has no delete; the client refuses a removal as Unsupported before any \
                 request",
            );
        })
        .await
    };
    // No `report_cleanup`: its line says everything was removed, and the values stay.
    not_applicable(TEST, "cleanup", NO_DELETE);
    if let Err(e) = body {
        std::panic::resume_unwind(e.into_panic());
    }
}

/// What applies of the record-level round trip: the client offers no record-level operation, so
/// each one is refused before any request, and the change of the TTL alone is refused too.
///
/// Writes nothing. Requests: none; checked through the request record. `set_rrset` of a TXT set
/// at the registration's name (as a create, and as a change of the TTL alone with
/// `Expect::Matches`), `get_rrset`, `list_rrsets` and `delete_rrset` with `Expect::Matches` are
/// each `Unsupported`; `add_txt_value` with an explicit TTL, the one way the client could be
/// asked for a TTL, is `InvalidInput` (the server chooses the TTL). Name servers: none (nothing is
/// written).
///
/// Well under a second (estimate: no run has happened). Leaves nothing behind; the name is
/// announced only because a defect could write there.
///
/// NOT APPLICABLE: a generated name (the name is the registration's); the create, the read, the
/// listing, the replacement, the unchanged repeat, the change of the TTL alone and the delete
/// with `Matches`, and the name-server waits after them (the client offers no record-level
/// operation: the API has no read and no delete). NOT COVERED: nothing.
///
/// After a rate refusal nothing more is sent (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_acme_dns_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let name = live_name(&zone);
    let value = live_value(common::live::random_u64(), 0);
    not_applicable(TEST, "a generated name", FIXED_NAME);
    common::live::announce(TEST, &[&name]);
    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            let log = common::live::log();
            let set = RrSet::new(
                name.clone(),
                RecordType::TXT,
                None,
                [value.to_data().unwrap()],
            )
            .unwrap();
            let ttl = Some(RrsetTtl::from_secs(60).unwrap());
            let retimed = set.clone().with_ttl(ttl);
            let unsupported = |what: &str, outcome: Result<(), Error>| {
                eprintln!("live: {TEST}: {what}: {outcome:?}");
                assert!(
                    matches!(&outcome, Err(e) if e.kind() == ErrorKind::Unsupported),
                    "{what}: {outcome:?}"
                );
            };
            let mark = log.mark();
            unsupported(
                "create",
                client
                    .set_rrset(&zone, &set, Expect::Absent)
                    .await
                    .map(drop),
            );
            unsupported(
                "read",
                client
                    .get_rrset(&zone, &name, RecordType::TXT)
                    .await
                    .map(drop),
            );
            unsupported("listing", client.list_rrsets(&zone).await.map(drop));
            common::live::stop_if_rate_refused(TEST);
            unsupported(
                "change of the TTL alone",
                client
                    .set_rrset(&zone, &retimed, Expect::Matches(&set))
                    .await
                    .map(drop),
            );
            common::live::stop_if_rate_refused(TEST);
            unsupported(
                "delete",
                client
                    .delete_rrset(&zone, &name, RecordType::TXT, Expect::Matches(&set))
                    .await
                    .map(drop),
            );
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.add_txt_value(&zone, &name, &value, ttl).await;
            eprintln!("live: {TEST}: add with an explicit TTL: {outcome:?}");
            assert!(
                matches!(&outcome, Err(e) if e.kind() == ErrorKind::InvalidInput),
                "{outcome:?}"
            );
            let sent = log.since(mark);
            eprintln!("live: {TEST}: sent {sent:?}");
            assert!(sent.is_empty(), "{sent:?}");
            not_applicable(
                TEST,
                "create, read, listing, replacement, unchanged repeat, change of the TTL alone, \
                 delete with Matches, and the name servers after each",
                "the client offers no record-level operation (the API has no read and no \
                 delete); each is refused as Unsupported before any request",
            );
        })
        .await
    };
    let body = common::live::body_ended(TEST, &[&name], body);
    common::live::report_cleanup(TEST, &[]);
    if let Err(e) = body {
        std::panic::resume_unwind(e);
    }
}

/// The probes of the standard (`common::live::probes`). At this provider only the first applies:
/// `check` of a zone the account does not hold (`zw-live-<random>.invalid`) reports it as not
/// found, since no registration is configured in it; `check` sends nothing.
///
/// Writes nothing; no request and no name-server wait; well under a second (estimate: no run has
/// happened). `ZONEWRIGHT_LIVE_ACME_DNS_PREFIX` must be set, as the shared helper reads it, although
/// nothing is written under it. Leaves nothing behind.
///
/// NOT APPLICABLE: the read in the missing zone (the client offers no read); the AAAA and NS sets
/// and the TTL bounds (the client writes no record-level set and the server chooses the TTL). NOT
/// COVERED: nothing.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_acme_dns_probes() {
    not_applicable(
        "probes",
        "the read in a zone the account does not hold, the AAAA and NS sets, the TTL bounds",
        "the client offers no read and no record-level write, and the server chooses the TTL",
    );
    common::live::probes(ID).await;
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

    /// True when nothing was sent since `mark`. Every request of this client is a write (the API
    /// has one, `POST /update`), so "no write" is "no request".
    fn none(&self, mark: usize) -> bool {
        self.since(mark).is_empty()
    }
}

/// What a run of the assumptions writes, built once for the run and for its record.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    /// The registration's `fulldomain`: the one name the run writes at.
    name: DomainName,
    /// In the order they are added: with the provider's default TTL; without a TTL; the one that
    /// displaces the first; the one two clients add at once.
    values: [Txt; 4],
    /// A distinct random tag for the inputs of the refusals.
    tag: u64,
}

impl Plan {
    /// The plan of a run in `zone` at the registration's `name`, which must be below the zone.
    fn new(zone: &DomainName, name: &DomainName) -> Plan {
        assert!(name.is_within(zone) && name != zone);
        let tag = common::live::random_u64();
        Plan {
            zone: zone.clone(),
            name: name.clone(),
            values: [0, 1, 2, 3].map(|i| live_value(tag, i)),
            tag: common::live::random_u64(),
        }
    }
}

/// An input `add_txt_value` refuses before any request: what it is, the zone, the name, the
/// value, the TTL, and the kind of the refusal.
type Refusal = (
    &'static str,
    DomainName,
    DomainName,
    Txt,
    Option<RrsetTtl>,
    ErrorKind,
);

/// The state of one run of the assumptions: the failures, whether the name servers are asked,
/// how many waits failed, and whether a rate refusal ended the writes.
struct Run {
    zone: DomainName,
    name: DomainName,
    dns: bool,
    dns_failures: usize,
    rate_refused: bool,
    failed: Vec<String>,
}

/// After this many failed waits the remaining questions are not asked (`TESTING_PROVIDERS.md`,
/// section 5, item 10).
const DNS_FAILURES: usize = 2;

impl Run {
    /// Records `ok` for `what`: printed as holding, or as `FAILED:` and kept for the end.
    fn check(&mut self, ok: bool, what: impl Into<String>) {
        let what = what.into();
        if ok {
            eprintln!("live: assumptions: {what}: holds");
        } else {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
    }

    /// `add_txt_value` of `value` at the run's name by `client`, through
    /// `common::live::settle_value`; prints the outcome and what was sent, and checks and returns
    /// whether it is `Accepted`. A rate refusal ends the writes of the run.
    async fn add(
        &mut self,
        client: &AnyProvider,
        requests: &Requests,
        what: &str,
        value: &Txt,
        ttl: Option<RrsetTtl>,
    ) -> bool {
        let (zone, name) = (self.zone.clone(), self.name.clone());
        let mark = requests.mark();
        let outcome = common::live::settle_value(
            "assumptions",
            what,
            client,
            &zone,
            &name,
            value,
            true,
            AddOutcome::Accepted,
            || client.add_txt_value(&zone, &name, value, ttl),
        )
        .await;
        eprintln!(
            "live: assumptions: {what}: {value:?} TTL {ttl:?}: {outcome:?}, sent {}",
            requests.sent(mark)
        );
        self.rate(&outcome);
        let accepted = matches!(outcome, Ok(AddOutcome::Accepted));
        self.check(accepted, format!("{what} is Accepted"));
        accepted
    }

    /// Notes a rate refusal: nothing more is sent (`TESTING_PROVIDERS.md`, section 4, rule 5).
    fn rate<T>(&mut self, outcome: &Result<T, Error>) {
        if matches!(outcome, Err(e) if e.kind() == ErrorKind::RateLimited) {
            self.rate_refused = true;
            eprintln!(
                "live: assumptions: a rate refusal: nothing more is sent; {} TXT holds what the \
                 run wrote",
                self.name
            );
        }
    }

    /// Asks every name server for the run's name until each serves `values` among others
    /// (`Dns::Present`, with the reason printed): a failed wait is recorded, and after
    /// [`DNS_FAILURES`] of them nothing more is asked.
    async fn present(&mut self, values: &[&Txt], when: &str) {
        let name = self.name.clone();
        if !self.dns {
            eprintln!("live: dns: NOT ASKED for {name} TXT {when} (a run against the mock)");
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            eprintln!("live: dns: NOT ASKED for {name} TXT {when}: earlier waits failed");
            return;
        }
        eprintln!(
            "live: assumptions: the name servers are asked with Dns::Present, not Exact: \
             {SHARED_SET}"
        );
        let expected = Dns::Present(values.iter().map(|v| v.to_data().unwrap()).collect());
        let zone = self.zone.clone();
        let task = name.clone();
        let served = tokio::spawn(async move {
            common::live::dns(ID, &zone, &task, RecordType::TXT, expected).await;
        })
        .await
        .is_ok();
        if !served {
            self.dns_failures += 1;
        }
        self.check(
            served,
            format!("every name server serves the values at {name} {when}"),
        );
    }

    /// An observation of what the name servers serve at the run's name: waits up to the
    /// propagation timeout for `expected` and prints each server's answer; never fails.
    async fn observe(&self, expected: Dns, when: &str) {
        if !self.dns {
            eprintln!(
                "live: observe: NOT ASKED for {} TXT {when} (a run against the mock)",
                self.name
            );
            return;
        }
        eprintln!("live: observe: {} TXT {when}", self.name);
        live_observe(&self.zone, &self.name, RecordType::TXT, expected).await;
    }
}

/// True when `ZONEWRIGHT_LIVE_DNS=off` turns the name-server questions off.
#[cfg(feature = "inspector")]
fn live_dns_off() -> bool {
    std::env::var("ZONEWRIGHT_LIVE_DNS").is_ok_and(|v| v == "off")
}

/// The wait of an observation: the provider's propagation timeout, unless
/// `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS` overrides it.
#[cfg(feature = "inspector")]
fn live_dns_timeout() -> Duration {
    std::env::var("ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .or(ID.meta().default_propagation_timeout)
        .unwrap_or(Duration::from_secs(300))
}

/// Asks every authoritative name server of `zone` for `name` and `rtype` until each answers as
/// `expected` or the wait of [`live_dns_timeout`] has passed, and prints each server's last
/// answer and when it first answered as expected. An observation: it fails nothing.
#[cfg(feature = "inspector")]
async fn live_observe(zone: &DomainName, name: &DomainName, rtype: RecordType, expected: Dns) {
    use zonewright::inspector::{
        Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, Report,
        WaitOptions,
    };

    if live_dns_off() {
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
    let condition = match expected {
        Dns::Present(records) => Condition::Present(records),
        Dns::Exact(records) => Condition::Exact(records),
        Dns::Absent(records) => Condition::Absent(records),
    };
    let expectation = Expectation::new(Question::new(name.clone(), rtype), condition);
    let timeout = live_dns_timeout();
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
async fn live_observe(_zone: &DomainName, name: &DomainName, rtype: RecordType, _expected: Dns) {
    eprintln!("live: observe: SKIPPED for {name} {rtype} (built without the inspector feature)");
}

/// One round of the question `<zone> NS` at every authoritative name server of `zone`, printing
/// each server's answer (`TESTING_PROVIDERS.md`, section 5, item 5). An observation: it fails
/// nothing.
#[cfg(feature = "inspector")]
async fn live_observe_zone_ns(zone: &DomainName) {
    use zonewright::inspector::{Inspector, InspectorConfig, Question};

    if live_dns_off() {
        eprintln!("live: observe: SKIPPED for {zone} NS (ZONEWRIGHT_LIVE_DNS=off)");
        return;
    }
    let inspector = match Inspector::new(InspectorConfig::default()) {
        Ok(inspector) => inspector,
        Err(e) => {
            eprintln!("live: observe: {zone} NS: no inspector: {e:?}");
            return;
        }
    };
    match inspector
        .observe(zone, &[Question::new(zone.clone(), RecordType::NS)])
        .await
    {
        Ok(rows) => {
            for (server, answers) in rows {
                eprintln!(
                    "live: observe: {zone} NS at {:?} {:?}: {answers:?} not_asked={:?}",
                    server.name, server.addr, server.not_asked
                );
            }
        }
        Err(e) => eprintln!("live: observe: {zone} NS: the name servers were not asked: {e:?}"),
    }
}

/// Without the `inspector` feature the name servers are not asked; the skip is printed.
#[cfg(not(feature = "inspector"))]
async fn live_observe_zone_ns(zone: &DomainName) {
    eprintln!("live: observe: SKIPPED for {zone} NS (built without the inspector feature)");
}

/// The items of the assumptions test (`TESTING_PROVIDERS.md`, section 6), as far as the client
/// offers them; `live_acme_dns_assumptions` documents each. `client` and `other` are clients of
/// different contexts for the same registrations; `requests` is where their requests are
/// recorded; `dns` turns the name-server questions on. Returns the checks that did not hold.
async fn assumptions_steps(
    plan: Plan,
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
    requests: Requests,
    dns: bool,
) -> Vec<String> {
    const TEST: &str = "assumptions";
    let Plan {
        zone,
        name,
        values,
        tag,
    } = plan;
    let mut run = Run {
        zone: zone.clone(),
        name: name.clone(),
        dns,
        dns_failures: 0,
        rate_refused: false,
        failed: Vec::new(),
    };
    let unsupported = |outcome: &Result<(), Error>| matches!(outcome, Err(e) if e.kind() == ErrorKind::Unsupported);
    not_applicable(TEST, "a generated label", FIXED_NAME);

    // 1. The zone itself, read only.
    let mark = requests.mark();
    let report = client.check([&zone]).await;
    eprintln!(
        "live: {TEST}: check: {report:?}, sent {}",
        requests.sent(mark)
    );
    run.check(
        report
            .as_ref()
            .is_ok_and(|r| !r.credentials_verified && r.zones[0].found)
            && requests.none(mark),
        "check finds the zone, says the credentials were not tested, and sends nothing",
    );
    for rtype in [RecordType::SOA, RecordType::NS] {
        let mark = requests.mark();
        let outcome = client.get_rrset(&zone, &zone, rtype).await.map(drop);
        eprintln!(
            "live: {TEST}: the zone's {rtype} reads as {outcome:?}, sent {}",
            requests.sent(mark)
        );
        run.check(
            unsupported(&outcome) && requests.none(mark),
            format!("the client offers no read of the zone's {rtype} and sends nothing"),
        );
    }
    if dns {
        live_observe_zone_ns(&zone).await;
    } else {
        eprintln!("live: observe: NOT ASKED for {zone} NS (a run against the mock)");
    }

    // 2. What the client writes: TXT values at the registration's name.
    let set = RrSet::new(
        name.clone(),
        RecordType::TXT,
        None,
        [values[0].to_data().unwrap()],
    )
    .unwrap();
    let mark = requests.mark();
    let outcome = client
        .set_rrset(&zone, &set, Expect::Absent)
        .await
        .map(drop);
    eprintln!(
        "live: {TEST}: set_rrset of a TXT set: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    run.check(
        unsupported(&outcome) && requests.none(mark),
        "set_rrset is Unsupported and sends nothing",
    );
    not_applicable(
        TEST,
        "sets of every writable type, read back and set again",
        "the capabilities call no type writable and the API has no read: the only write stores \
         one TXT value",
    );
    not_applicable(
        TEST,
        "names below the label, a wildcard, _svc._tcp",
        FIXED_NAME,
    );
    not_applicable(
        TEST,
        "TXT classes other than 43 characters of A-Z a-z 0-9 - _",
        "the server takes no other value (validTXT); the client refuses each before any request \
         (item 7)",
    );
    not_applicable(
        TEST,
        "a TTL on a set",
        "the server chooses the TTL; an add asks for the provider's default or for none",
    );
    let first = run
        .add(
            &client,
            &requests,
            "add with the provider's default TTL",
            &values[0],
            Some(RrsetTtl::ProviderDefault),
        )
        .await;
    if run.rate_refused {
        return run.failed;
    }
    let after_first = std::time::Instant::now();
    let second = run
        .add(&client, &requests, "add without a TTL", &values[1], None)
        .await;
    if run.rate_refused {
        return run.failed;
    }
    // Item 10, `state.rs`: the server stamps writes with whole seconds, so the client keeps the
    // sends to one name at least a second apart for the oldest value to be the one overwritten.
    let spacing = after_first.elapsed();
    run.check(
        first && spacing >= Duration::from_secs(1),
        format!("the second send to the name ended {spacing:?} after the first: a second or more"),
    );
    // A repeat of a value this context sent: not sent again, still `Accepted`.
    let mark = requests.mark();
    let outcome = client.add_txt_value(&zone, &name, &values[1], None).await;
    eprintln!(
        "live: {TEST}: the repeat of a value: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    run.check(
        matches!(outcome, Ok(AddOutcome::Accepted)) && requests.none(mark),
        "a repeat of a value this context sent is Accepted and sends nothing",
    );

    // 3. The listing and the read.
    for (what, outcome) in [
        ("list_rrsets", client.list_rrsets(&zone).await.map(drop)),
        (
            "get_rrset of the name's TXT set",
            client
                .get_rrset(&zone, &name, RecordType::TXT)
                .await
                .map(drop),
        ),
    ] {
        eprintln!("live: {TEST}: {what}: {outcome:?}");
        run.check(unsupported(&outcome), format!("{what} is Unsupported"));
    }
    run.check(requests.none(mark), "the listing and the read send nothing");
    not_applicable(
        TEST,
        "the listing and the reads of what was written",
        "the API has no read",
    );

    // 4. The name servers; not after a failed add (`TESTING_PROVIDERS.md`, section 5, item 9).
    if first && second {
        run.present(&[&values[0], &values[1]], "after the first two adds")
            .await;
    } else {
        common::live::not_asked(TEST, &name, RecordType::TXT, "an add failed");
    }

    // 5. Replacements: the one a value operation makes is the rotation; a third value displaces
    // the oldest (item 10, `state.rs`: "the oldest value is the one overwritten").
    not_applicable(
        TEST,
        "replacements of a set (members, targets, priorities, ports)",
        "the client writes no set; an add displaces the oldest value of the two",
    );
    let third = run
        .add(
            &client,
            &requests,
            "add of a third value, which displaces the oldest",
            &values[2],
            None,
        )
        .await;
    if run.rate_refused {
        return run.failed;
    }
    if third {
        run.present(&[&values[1], &values[2]], "after the third add")
            .await;
    } else {
        common::live::not_asked(TEST, &name, RecordType::TXT, "the third add failed");
    }
    run.observe(
        Dns::Exact(vec![
            values[1].to_data().unwrap(),
            values[2].to_data().unwrap(),
        ]),
        "after the third add: exactly the two most recent values (an observation)",
    )
    .await;

    // 6. A change of the TTL alone.
    not_applicable(
        TEST,
        "a change of the TTL alone",
        "the server chooses the TTL; the client refuses an explicit TTL (item 7)",
    );

    // 7. Refusals before any write.
    let mark = requests.mark();
    let fresh = |i: u8| live_value(tag, i);
    let label = format!("zw-live-{tag:016x}");
    let refused: Vec<Refusal> = vec![
        (
            "a name outside the zone",
            zone.clone(),
            dn(&format!("{label}.invalid")),
            fresh(10),
            None,
            ErrorKind::NameOutsideZone,
        ),
        (
            "a name in the zone that is no registration's",
            zone.clone(),
            zone.prepend(&label).unwrap(),
            fresh(11),
            None,
            ErrorKind::InvalidInput,
        ),
        (
            "a name below the registration's",
            zone.clone(),
            name.prepend(&label).unwrap(),
            fresh(12),
            None,
            ErrorKind::InvalidInput,
        ),
        (
            "a wildcard below the registration's name",
            zone.clone(),
            name.prepend("*").unwrap(),
            fresh(13),
            None,
            ErrorKind::InvalidInput,
        ),
        (
            "a wildcard zone",
            zone.prepend("*").unwrap(),
            name.clone(),
            fresh(14),
            None,
            ErrorKind::InvalidInput,
        ),
        (
            "the root as the zone",
            DomainName::root(),
            name.clone(),
            fresh(15),
            None,
            ErrorKind::InvalidInput,
        ),
        (
            "an explicit TTL",
            zone.clone(),
            name.clone(),
            fresh(16),
            Some(RrsetTtl::from_secs(60).unwrap()),
            ErrorKind::InvalidInput,
        ),
    ];
    let classes: Vec<(&str, Txt)> = vec![
        ("42 characters", txt(&"a".repeat(42))),
        ("44 characters", txt(&"a".repeat(44))),
        (
            "spaces and ; inside",
            txt(&format!("{} a;b", "a".repeat(39))),
        ),
        (
            "a double quote inside",
            txt(&format!("{}\"b", "a".repeat(41))),
        ),
        (
            "wrapped in double quotes",
            txt(&format!("\"{}\"", "a".repeat(41))),
        ),
        ("a backslash", txt(&format!("{}\\b", "a".repeat(41)))),
        ("a dot", txt(&format!("{}.b", "a".repeat(41)))),
        ("a tab", txt(&format!("{}\tb", "a".repeat(41)))),
        (
            "text outside ASCII",
            txt(&format!("{}\u{e9}", "a".repeat(41))),
        ),
        ("exactly 255 octets", txt(&"a".repeat(255))),
        ("more than 255 octets", txt(&"a".repeat(256))),
        ("empty", txt("")),
        ("not UTF-8", Txt::new(vec![0xff_u8; 43]).unwrap()),
    ];
    let mut inputs = refused;
    for (what, value) in classes {
        inputs.push((
            what,
            zone.clone(),
            name.clone(),
            value,
            None,
            ErrorKind::InvalidInput,
        ));
    }
    for (what, zone, name, value, ttl, kind) in &inputs {
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.add_txt_value(zone, name, value, *ttl).await;
        eprintln!("live: {TEST}: refusal: {what}: {outcome:?}");
        run.rate(&outcome);
        run.check(
            matches!(&outcome, Err(e) if e.kind() == *kind),
            format!("add_txt_value refuses {what} as {kind:?}"),
        );
    }
    if run.rate_refused {
        return run.failed;
    }
    run.check(
        requests.none(mark),
        format!("the refusals sent nothing (sent {})", requests.sent(mark)),
    );
    not_applicable(
        TEST,
        "the refusals through set_rrset",
        "set_rrset is not offered (Unsupported, item 2)",
    );

    // 8. TXT value operations.
    let mark = requests.mark();
    let outcome = client
        .remove_txt_value(&zone, &name, &values[2])
        .await
        .map(drop);
    eprintln!(
        "live: {TEST}: remove_txt_value: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    run.check(
        unsupported(&outcome) && requests.none(mark),
        "remove_txt_value is Unsupported and sends nothing",
    );
    not_applicable(
        TEST,
        "a value leaves the set",
        "the API has no delete: a value leaves only when two later updates displace it",
    );
    // Two clients of different contexts add one value at once: each context remembers only its
    // own sends, so both send; the server writes the value into a slot each time.
    let (race, other_race) = {
        let add = |client: &Arc<AnyProvider>| {
            let (client, zone, name, value) = (
                client.clone(),
                zone.clone(),
                name.clone(),
                values[3].clone(),
            );
            async move {
                common::live::settle_value(
                    TEST,
                    "add at once",
                    &client,
                    &zone,
                    &name,
                    &value,
                    true,
                    AddOutcome::Accepted,
                    || client.add_txt_value(&zone, &name, &value, None),
                )
                .await
            }
        };
        let mark = requests.mark();
        let both = tokio::join!(add(&client), add(&other));
        eprintln!(
            "live: {TEST}: two clients add one value at once: {:?} and {:?}, sent {}",
            both.0,
            both.1,
            requests.sent(mark)
        );
        both
    };
    run.rate(&race);
    run.rate(&other_race);
    let raced =
        matches!(race, Ok(AddOutcome::Accepted)) && matches!(other_race, Ok(AddOutcome::Accepted));
    run.check(
        raced,
        "two clients of different contexts adding one value at once are both Accepted",
    );
    if run.rate_refused {
        return run.failed;
    }
    not_applicable(
        TEST,
        "how many copies a read finds after the two adds",
        "the API has no read; the name servers are asked instead",
    );
    if raced {
        run.present(&[&values[3]], "after the two adds at once")
            .await;
    } else {
        common::live::not_asked(TEST, &name, RecordType::TXT, "the two adds at once failed");
    }
    run.observe(
        Dns::Exact(vec![values[3].to_data().unwrap()]),
        "after the two adds at once: only that value, in both slots (an observation; another \
         value stays where the two writes met the same slot)",
    )
    .await;

    // 9. Deletes.
    let mark = requests.mark();
    let outcome = client
        .delete_rrset(&zone, &name, RecordType::TXT, Expect::Any)
        .await
        .map(drop);
    eprintln!(
        "live: {TEST}: delete_rrset: {outcome:?}, sent {}",
        requests.sent(mark)
    );
    run.check(
        unsupported(&outcome) && requests.none(mark),
        "delete_rrset is Unsupported and sends nothing",
    );
    not_applicable(
        TEST,
        "the deletes and the wait for their absence",
        NO_DELETE,
    );

    // 10. The client's assumptions: checked in items 2 (the spacing) and 5 (the rotation).
    eprintln!(
        "live: {TEST}: the client's assumption (state.rs: the oldest value is the one \
         overwritten when the sends are a second apart) was checked in items 2 and 5"
    );

    // 11. The experiment.
    not_applicable(
        TEST,
        "the experiment (asked-first A and a wildcard under a second label)",
        "the client writes no A set and no name but the registration's",
    );
    run.failed
}

/// Exercises everything the client assumes (`TESTING_PROVIDERS.md`, section 6) at the one name the
/// client writes at: the `fulldomain` of the first registration in
/// `ZONEWRIGHT_LIVE_ACME_DNS_CREDENTIALS`, below the zone `ZONEWRIGHT_LIVE_ACME_DNS_ZONE` (the
/// acme-dns server's own domain). Every item prints what it met (`live: assumptions: ...`); a
/// check that does not hold is printed as `FAILED:` and the run goes on, and the test fails at its
/// end with the list. Its items are `assumptions_steps`, which
/// `acme_dns_assumptions_steps_hold_against_the_mock` runs against the mock in the default test
/// run. Every add goes through `common::live::settle_value`.
///
/// 1. The zone itself, read only: `check` finds the zone, reports `credentials_verified: false`
///    and sends nothing; the zone's SOA and NS through `get_rrset` are `Unsupported` with no
///    request (the API lists neither); the zone's NS at the name servers, one round, as an
///    observation.
/// 2. What the client writes: `set_rrset` is `Unsupported` with no request; a value with
///    `RrsetTtl::ProviderDefault` and one without a TTL are added (`Accepted`, one request each);
///    the second send ends at least a second after the first (item 10); a repeat of the second
///    value is `Accepted` with no request.
/// 3. `list_rrsets` and `get_rrset` of the name are `Unsupported` with no request.
/// 4. Every name server serves both values (`Dns::Present`: the set is the registration's two
///    rotating slots, shared with every writer of the registration).
/// 5. The rotation: a third value is added; every name server serves it and the second value
///    (`Dns::Present`), which is the check that the oldest value was the one displaced (item 10);
///    then, as an observation, whether they serve exactly those two.
/// 6. NOT APPLICABLE (the server chooses the TTL); the refusal of an explicit TTL is in item 7.
/// 7. Refused by `add_txt_value` before any request, with no request since the item began: a name
///    outside the zone (`NameOutsideZone`); a name in the zone that is no registration's, a name
///    below the registration's, a wildcard below it, a wildcard zone, the root as the zone, an
///    explicit TTL (`InvalidInput`); values of 42 and 44 characters, with spaces and `;`, a double
///    quote, wrapped in double quotes, a backslash, a dot, a tab, text outside ASCII, exactly 255
///    octets, 256 octets, empty, not UTF-8 (`InvalidInput`).
/// 8. `remove_txt_value` is `Unsupported` with no request; two clients of different contexts add
///    one value at once, both `Accepted`; every name server serves it (`Dns::Present`); whether it
///    is the only value served is an observation (two writes within one second of the previous
///    one can meet the same slot: the server orders the slots by whole seconds only).
/// 9. `delete_rrset` is `Unsupported` with no request.
/// 10. The one hit of the assumptions grep (`state.rs`: with the sends a second apart, "the oldest
///     value is the one overwritten, as the memory assumes"): checked in items 2 and 5.
///
/// Requests: 5 `POST /update` (three adds by one client, one by each of two clients at once);
/// nothing else is sent. Name servers: one round for the zone's NS (observation), three waits
/// with `Dns::Present` and two observations, each up to the provider's propagation timeout
/// (60 s). Pacing adds about 2.2 s. Expected duration: a few seconds when the server answers at
/// once, at most about 6 minutes (estimate: no run has happened).
///
/// Leaves behind by design: the last values written, in the registration's two slots (the API
/// has no delete; the next two updates displace them). The NOT APPLICABLE line of the cleanup
/// says so, and no line claims a cleanup. `ZONEWRIGHT_LIVE_ACME_DNS_PREFIX` is not used.
///
/// NOT APPLICABLE, each printed by the run: a generated label and names below it, a wildcard,
/// `_svc._tcp` (the name is the registration's); sets of every writable type, read back and set
/// again (no type is writable; the API has no read); TXT classes other than 43 characters of the
/// base64url alphabet (the server takes no other; each is a refusal of item 7); a TTL on a set and
/// a change of the TTL alone (the server chooses the TTL); the listing and the reads (no read);
/// replacements of a set (no set is written; the rotation stands in item 5); the refusals through
/// `set_rrset` (not offered); a value leaving the set and the copies a read finds (no delete, no
/// read); the deletes and the wait for their absence (no delete); the experiment (no A set, no
/// other name); the cleanup (no delete). `Dns::Exact` is replaced by `Dns::Present` (the set is
/// shared with the rotation).
///
/// NOT COVERED: an unknown outcome of an update (a timeout or a 5xx cannot be caused on demand,
/// and could not be settled by a read: `common::live::settle_value` would report the read's
/// `Unsupported`); the server's refusals (`401` `forbidden`, `400` `bad_txt` and
/// `bad_subdomain`), since the client never sends an input the server refuses and the account
/// holds valid credentials; another process writing to the registration between the client's
/// sends (no second writer in a run, safety rule 7); a rate limit (acme-dns documents none).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_acme_dns_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with a memory of sends and name locks, of its own.
    let (other, _) = common::live::client(ID);
    let name = live_name(&zone);
    let plan = Plan::new(&zone, &name);
    common::live::announce(TEST, &[&plan.name]);
    let outcome = tokio::spawn(assumptions_steps(plan, client, other, Requests::Live, true)).await;
    // No `report_cleanup`: its line says everything was removed, and the values stay.
    not_applicable(TEST, "cleanup", NO_DELETE);
    let failed = match outcome {
        Ok(failed) => failed,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    };
    assert!(
        failed.is_empty(),
        "{} assumptions did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
}

/// The twin of `live_acme_dns_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers. Every item holds; the mock received
/// exactly the five updates of the run; and what is left is what the run leaves by design: the
/// value the two clients added at once, in both slots of the registration, and nothing in the
/// other registration.
#[tokio::test]
async fn acme_dns_assumptions_steps_hold_against_the_mock() {
    let mock = AcmeDnsMock::start(Seed::standard()).await;
    let settings = serde_json::json!({ "server_url": mock.base_url() }).to_string();
    let credentials =
        serde_json::json!({ "registrations": mock.control().registrations_text() }).to_string();
    // Each client with a context of its own.
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &settings,
                &SecretString::from(credentials.clone()),
                &context(),
            )
            .unwrap(),
        )
    };
    let plan = Plan::new(&zone(), &name(&mock, 0));
    let failed = assumptions_steps(
        plan.clone(),
        build(),
        build(),
        Requests::Mock(mock.log().clone()),
        false,
    )
    .await;
    assert!(failed.is_empty(), "{failed:#?}");
    assert_eq!(updates(&mock), 5);
    let control = mock.control();
    let last = plan.values[3].as_str().unwrap().to_owned();
    assert_eq!(control.values(&control.subdomain(0)), [last.clone(), last]);
    assert!(control.values(&control.subdomain(1)).is_empty());
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// What the mock holds, answered by a DNS mock through a link. The client cannot remove a value,
/// so `common::link::txt_round_trip` does not fit; the round trip is written out here.
#[cfg(feature = "inspector")]
mod over_dns {
    use zonewright::RecordType;
    use zonewright_mock::changes::ChangeSource;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};

    use super::common::link::{ask, is_absent, txt, values};
    use super::{ZONE, add, setup, value};

    #[tokio::test]
    async fn acme_dns_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        assert_eq!(ChangeSource::published(&mock).zones, [ZONE]);
        let first = mock.control().fulldomain(0);
        let second = mock.control().fulldomain(1);
        // Nothing is served before a value is written.
        let answer = ask(dns.addr(), &first, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");

        add(&mock, &client, 0, &value('a')).await.unwrap();
        add(&mock, &client, 1, &value('b')).await.unwrap();
        link.settled().await;
        // Each value at the `fulldomain` of its own registration, under the server's domain.
        assert_eq!(
            values(ask(dns.addr(), &first, RecordType::TXT).await),
            [txt(&value('a'))]
        );
        assert_eq!(
            values(ask(dns.addr(), &second, RecordType::TXT).await),
            [txt(&value('b'))]
        );

        // A registration holds two values: a second write fills the other slot, a third
        // replaces the oldest.
        let subdomain = mock.control().subdomain(0);
        mock.control().write(&subdomain, &value('c'));
        link.settled().await;
        let mut both = values(ask(dns.addr(), &first, RecordType::TXT).await);
        both.sort_by_key(ToString::to_string);
        assert_eq!(both, [txt(&value('a')), txt(&value('c'))]);
        mock.control().write(&subdomain, &value('d'));
        link.settled().await;
        let mut both = values(ask(dns.addr(), &first, RecordType::TXT).await);
        both.sort_by_key(ToString::to_string);
        assert_eq!(both, [txt(&value('c')), txt(&value('d'))]);
        assert_eq!(link.skipped(), 0);
    }

    #[tokio::test]
    async fn acme_dns_reset_returns_the_mock_to_its_seed() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = link(&mock, &dns, LinkOptions::new());
        let name = mock.control().fulldomain(0);
        add(&mock, &client, 0, &value('a')).await.unwrap();
        link.settled().await;
        assert!(!is_absent(&ask(dns.addr(), &name, RecordType::TXT).await));

        mock.control().reset();
        link.settled().await;
        assert_eq!(mock.control().stored(), 0);
        let answer = ask(dns.addr(), &name, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");
        assert!(mock.log().is_empty());

        add(&mock, &client, 0, &value('b')).await.unwrap();
        assert_eq!(
            mock.control().values(&mock.control().subdomain(0)),
            [value('b')]
        );
    }
}

// ---- What is not offered ------------------------------------------------------------------------

/// What acme-dns does not offer is `Unsupported` before any request (the API has `/update` only):
/// the kept reading of TXT (with the part `TxtBoundariesKept` where the operation itself is
/// offered), `get_soa`, `update_soa`, and a write of the NS rrset at the zone apex (with the part
/// `ApexNs` where NS can be written, `UnsupportedRecordType` where it cannot).
#[tokio::test]
async fn acme_dns_extras_not_offered_send_nothing() {
    use zonewright::{Operation, OperationPart, TxtBoundaries};
    let (mock, client) = setup().await;
    let caps = &zonewright::ProviderId::AcmeDns.meta().capabilities;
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
