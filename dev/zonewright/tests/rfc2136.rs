//! Tests of the RFC 2136 client (`rfc2136`) against its mock.
#![cfg(feature = "rfc2136")]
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

use base64::Engine as _;
use secrecy::SecretString;
use zonewright::providers::rfc2136::{Rfc2136, Rfc2136Config, Rfc2136Credentials};
use zonewright::{
    AddOutcome, AnyProvider, CharacterStrings, Context, ContextOptions, DeleteOutcome, DomainName,
    Error, ErrorKind, Expect, Provider, ProviderId, RecordData, RecordType, RemoveOutcome, RrSet,
    RrsetTtl, SetOutcome, SkipReason, Soa, SoaField, SoaFields, TargetName, Ttl, Txt,
    TxtBoundaries, ZoneListing,
};
use zonewright_mock::rfc2136::{
    BADKEY, BADSIG, BADTIME, CLASS_ANY, CLASS_IN, CLASS_NONE, Call, FORMERR, Fault, KEY_NAME_384,
    KEY_NAME_512, MockKey, MockRecord, NOERROR, NOTAUTH, NXDOMAIN, NXRRSET, Op, REFUSED,
    Rfc2136Mock, SERVFAIL, STANDARD_SECRET, STANDARD_SECRET_384, STANDARD_SECRET_512, Seed, TYPE_A,
    TYPE_ANY, TYPE_AXFR, TYPE_CNAME, TYPE_TXT, txt_rdata,
};

use common::echo::{LogCapture, assert_clean};
use common::{context, dn};

// ---- Fixtures ----------------------------------------------------------------------------------

/// The owner name most tests write to.
const NAME: &str = "_acme-challenge.example.org";
/// The same, as the mock spells names.
const NAME_DOT: &str = "_acme-challenge.example.org.";
/// The standard key's name as a setting spells it.
const KEY: &str = "zw-test-key";
/// The TTL the client writes when none is given (the default of the `ttl` setting).
const DEFAULT_TTL: u32 = 60;

/// Every operation's slack for the back-off of three attempts (500 ms + 1000 ms, plus jitter).
const SLOW: Duration = Duration::from_secs(10);

fn zone() -> DomainName {
    dn("example.org")
}

fn name() -> DomainName {
    dn(NAME)
}

fn txt(value: &str) -> Txt {
    Txt::new(value).unwrap()
}

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn hex(bytes: &[u8], upper: bool) -> String {
    bytes
        .iter()
        .map(|b| {
            if upper {
                format!("{b:02X}")
            } else {
                format!("{b:02x}")
            }
        })
        .collect()
}

fn settings(mock: &Rfc2136Mock, key_name: &str) -> Rfc2136Config {
    Rfc2136Config::new(mock.server(), key_name.to_owned())
}

fn credentials(secret: &[u8]) -> Rfc2136Credentials {
    Rfc2136Credentials::new(SecretString::from(b64(secret)))
}

fn client_with(mock: &Rfc2136Mock, key_name: &str, secret: &[u8], ctx: &Context) -> Rfc2136 {
    Rfc2136::new(settings(mock, key_name), credentials(secret), ctx).unwrap()
}

async fn setup() -> (Rfc2136Mock, Rfc2136) {
    setup_with(Seed::standard()).await
}

async fn setup_with(seed: Seed) -> (Rfc2136Mock, Rfc2136) {
    let mock = Rfc2136Mock::start(seed).await;
    let client = client_with(&mock, KEY, STANDARD_SECRET, &context());
    (mock, client)
}

/// A context whose exchanges time out after `ms` milliseconds.
fn context_with_timeout(ms: u64) -> Context {
    let mut options = ContextOptions::default();
    options.loopback_only = true;
    options.request_timeout = Duration::from_millis(ms);
    Context::new(options).unwrap()
}

async fn add(client: &impl Provider, value: &str) -> Result<AddOutcome, Error> {
    tokio::time::timeout(
        SLOW,
        client.add_txt_value(&zone(), &name(), &txt(value), None),
    )
    .await
    .expect("the operation is bounded")
}

async fn remove(client: &impl Provider, value: &str) -> Result<RemoveOutcome, Error> {
    tokio::time::timeout(SLOW, client.remove_txt_value(&zone(), &name(), &txt(value)))
        .await
        .expect("the operation is bounded")
}

fn queries(mock: &Rfc2136Mock) -> usize {
    mock.control().count(Op::Query)
}

/// The UPDATEs that change something: those with records in their update section. An UPDATE of
/// prerequisites only (`check`, and the probe of a read that found records, which tells a
/// stored name from a wildcard's answer) is not counted; [`probes`] counts those.
fn updates(mock: &Rfc2136Mock) -> usize {
    mock.control()
        .calls()
        .iter()
        .filter(|c| c.op == Op::Update && !c.updates.is_empty())
        .count()
}

/// The UPDATEs of prerequisites only.
fn probes(mock: &Rfc2136Mock) -> usize {
    mock.control()
        .calls()
        .iter()
        .filter(|c| c.op == Op::Update && c.updates.is_empty())
        .count()
}

/// The kinds of the requests received, an UPDATE of prerequisites only left out.
fn ops_without_probes(mock: &Rfc2136Mock) -> Vec<Op> {
    mock.control()
        .calls()
        .iter()
        .filter(|c| c.op == Op::Query || !c.updates.is_empty())
        .map(|c| c.op)
        .collect()
}

/// The records of the update section of every update received, flattened.
fn update_records(mock: &Rfc2136Mock) -> Vec<(u16, u16, u32, Vec<u8>)> {
    mock.control()
        .calls()
        .iter()
        .filter(|c| c.op == Op::Update)
        .flat_map(|c| c.updates.iter())
        .map(|u| (u.class, u.rtype, u.ttl, u.rdata.clone()))
        .collect()
}

/// The TTLs of the TXT records at `NAME`, by value.
fn ttls(mock: &Rfc2136Mock) -> Vec<(String, u32)> {
    let mut out: Vec<(String, u32)> = mock
        .control()
        .records(NAME_DOT)
        .into_iter()
        .filter(|r| r.rtype == TYPE_TXT)
        .map(|r| {
            let data = zonewright_mock::rfc2136::txt_data(&r.rdata).unwrap();
            (String::from_utf8(data).unwrap(), r.ttl)
        })
        .collect();
    out.sort();
    out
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

assert_not_impl!(Rfc2136: std::fmt::Display, serde::Serialize);
assert_not_impl!(Rfc2136Credentials: std::fmt::Display, serde::Serialize);

/// A synthetic TSIG secret, distinctive in base64 and in hex.
const CANARY_SECRET: &[u8; 32] = b"cAnary-TSIG-secret/+=@ \"'&<>\\~*!";
/// The key name the mock knows the canary secret under.
const CANARY_KEY: &str = "zw-canary-key";

fn canary_seed() -> Seed {
    let mut seed = Seed::standard();
    seed.keys.push(MockKey {
        name: format!("{CANARY_KEY}."),
        algorithm: "hmac-sha256.".to_owned(),
        secret: CANARY_SECRET.to_vec(),
    });
    seed
}

/// The secret in every spelling a configuration or a log could carry it: base64 (with and
/// without padding), lowercase and uppercase hex, and the raw text.
fn secret_spellings(secret: &[u8]) -> Vec<String> {
    let mut out = vec![
        b64(secret),
        b64(secret).trim_end_matches('=').to_owned(),
        hex(secret, false),
        hex(secret, true),
    ];
    if let Ok(text) = std::str::from_utf8(secret) {
        out.push(text.to_owned());
    }
    out
}

/// Every request MAC the mock saw, in base64 and hex.
fn mac_spellings(calls: &[Call]) -> Vec<String> {
    calls
        .iter()
        .filter(|c| !c.request_mac.is_empty())
        .flat_map(|c| {
            [
                b64(&c.request_mac),
                hex(&c.request_mac, false),
                hex(&c.request_mac, true),
            ]
        })
        .collect()
}

fn assert_no_spelling(what: &str, text: &str, spellings: &[String]) {
    for spelling in spellings {
        assert!(
            !text.contains(spelling.as_str()),
            "{what} leaks {spelling:?}: {text}"
        );
        // A fragment of a long spelling is a leak too.
        if spelling.len() >= 16 {
            for start in 0..=spelling.len() - 16 {
                if let Some(fragment) = spelling.get(start..start + 16) {
                    assert!(!text.contains(fragment), "{what} leaks a fragment: {text}");
                }
            }
        }
    }
}

/// The TSIG secret, in base64 and in hex, and the MAC of any message, never occur in an error,
/// a zone check's detail or the client's `Debug`, across the error paths of the mock (design
/// section 12.2: the RFC 2136 equivalent of the HTTP echo test).
#[tokio::test]
async fn rfc2136_secret_not_in_errors() {
    let mock = Rfc2136Mock::start(canary_seed()).await;
    let control = mock.control();
    control.add_txt(NAME_DOT, "present", 60);
    let ctx = context();
    let good = client_with(&mock, CANARY_KEY, CANARY_SECRET, &ctx);
    // The canary secret under a name the server knows with another secret: BADSIG.
    let badsig = client_with(&mock, KEY, CANARY_SECRET, &ctx);
    // The canary secret under a name the server does not know: BADKEY.
    let badkey = client_with(&mock, "zw-unknown-key", CANARY_SECRET, &ctx);
    let slow_ctx = context_with_timeout(200);
    let slow = client_with(&mock, CANARY_KEY, CANARY_SECRET, &slow_ctx);

    let mut texts: Vec<(String, String)> = Vec::new();
    let mut failures = Vec::new();
    let mut record = |label: &str, result: Result<String, Error>| match result {
        Ok(ok) => texts.push((label.to_owned(), ok)),
        Err(e) => {
            failures.push(label.to_owned());
            texts.push((label.to_owned(), format!("{e} {e:?}")));
        }
    };
    record(
        "badsig add",
        add(&badsig, "v1").await.map(|o| format!("{o:?}")),
    );
    record(
        "badkey remove",
        remove(&badkey, "present").await.map(|o| format!("{o:?}")),
    );
    record(
        "badkey check",
        badkey.check(&[zone()]).await.map(|r| format!("{r:?}")),
    );
    record(
        "badsig check without zones",
        badsig.check(&[]).await.map(|r| format!("{r:?}")),
    );
    control.clock_skew(1000);
    record(
        "badtime add",
        add(&good, "v1").await.map(|o| format!("{o:?}")),
    );
    control.clock_skew(0);
    for (label, fault) in [
        ("unsigned", Fault::any().unsigned()),
        ("corrupt mac", Fault::any().corrupt_mac()),
        ("other key", Fault::any().other_key()),
        ("time offset", Fault::any().time_offset(1000)),
        ("wrong id", Fault::any().wrong_id()),
        ("wrong question", Fault::any().wrong_question()),
        ("short length", Fault::any().short_length()),
        ("refused", Fault::on_write().rcode(REFUSED)),
        ("formerr", Fault::on_write().rcode(FORMERR)),
        ("notauth", Fault::on_write().rcode(NOTAUTH)),
        ("servfail", Fault::any().rcode(SERVFAIL).times(3)),
        ("closed", Fault::any().close().times(3)),
        ("truncated", Fault::any().truncate().times(3)),
    ] {
        control.push(fault);
        record(label, add(&good, "v2").await.map(|o| format!("{o:?}")));
        control.add_txt(NAME_DOT, "v2", 60);
        // Leave the state as it was for the next path.
        let _ = remove(&good, "v2").await;
    }
    control.push(Fault::any().delay(Duration::from_millis(600)).times(3));
    record("timeout", add(&slow, "v3").await.map(|o| format!("{o:?}")));
    record(
        "check of a foreign zone",
        good.check(&[dn("other.org"), zone()])
            .await
            .map(|r| format!("{r:?}")),
    );
    control.push(Fault::on(Op::Update).rcode(REFUSED));
    record(
        "check refused",
        good.check(&[zone()]).await.map(|r| format!("{r:?}")),
    );

    // The record-level request kinds: query, conditional update of a set, deletion of a set.
    let r = rrset("sec.example.org", RecordType::A, None, &["192.0.2.1"]);
    record(
        "badsig record set",
        set(&badsig, &r, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
    );
    record(
        "badkey record get",
        get(&badkey, "sec.example.org", RecordType::A)
            .await
            .map(|o| format!("{o:?}")),
    );
    let record_faults = || {
        [
            ("record refused", Fault::on_write().rcode(REFUSED)),
            ("record servfail", Fault::on_write().rcode(SERVFAIL)),
            (
                "record tsig error",
                Fault::on_write().rcode(NOTAUTH).tsig_error(BADSIG),
            ),
            ("record corrupt mac", Fault::on_write().corrupt_mac()),
            ("record closed", Fault::on_write().close()),
        ]
    };
    for (label, fault) in record_faults() {
        control.push(fault);
        record(
            label,
            set(&good, &r, Expect::Any).await.map(|o| format!("{o:?}")),
        );
        // A forged answer comes after the server applied the update.
        let _ = delete(&good, "sec.example.org", RecordType::A, Expect::Any).await;
    }
    set(&good, &r, Expect::Any).await.unwrap();
    for (label, fault) in record_faults() {
        control.push(fault);
        record(
            label,
            delete(&good, "sec.example.org", RecordType::A, Expect::Any)
                .await
                .map(|o| format!("{o:?}")),
        );
        set(&good, &r, Expect::Any).await.unwrap();
    }
    for value in ["192.0.2.8", "192.0.2.9"] {
        control.push(Fault::on_write().foreign_record(mock_record(
            "sec.example.org",
            RecordType::A,
            60,
            value,
        )));
    }
    let other = rrset("sec.example.org", RecordType::A, None, &["192.0.2.2"]);
    record(
        "record conflict",
        set(&good, &other, Expect::Any)
            .await
            .map(|o| format!("{o:?}")),
    );
    record(
        "record precondition",
        set(&good, &other, Expect::Absent)
            .await
            .map(|o| format!("{o:?}")),
    );
    control.refuse_queries(true);
    record(
        "record read refused",
        get(&good, "sec.example.org", RecordType::A)
            .await
            .map(|o| format!("{o:?}")),
    );
    control.refuse_queries(false);

    // Configuration errors with the canary in the secret.
    for secret in [format!("{}!", b64(CANARY_SECRET)), b64(&CANARY_SECRET[..8])] {
        let err = Rfc2136::new(
            settings(&mock, CANARY_KEY),
            Rfc2136Credentials::new(SecretString::from(secret)),
            &ctx,
        )
        .unwrap_err();
        record("config", Err(err));
    }

    let mut secrets = secret_spellings(CANARY_SECRET);
    secrets.extend(mac_spellings(&control.calls()));
    assert!(texts.len() >= 20);
    for client in [&good, &badsig, &badkey, &slow] {
        texts.push(("client debug".to_owned(), format!("{client:?}")));
    }
    for (label, text) in &texts {
        assert_no_spelling(label, text, &secrets);
    }
    // The paths were reached: TSIG errors, forged answers and server refusals all failed.
    assert_eq!(failures.len(), 36, "{texts:#?}");
    assert!(control.calls().iter().any(|c| c.tsig_error == BADSIG));
    assert!(control.calls().iter().any(|c| c.tsig_error == BADKEY));
    assert!(control.calls().iter().any(|c| c.tsig_error == BADTIME));
}

/// A `tracing` capture at every level through a success, a TSIG failure and SERVFAIL holds the
/// client's events with the operation, the attempt, the RCODE and the duration, and no spelling
/// of the secret or of a MAC.
#[tokio::test(flavor = "current_thread")]
async fn rfc2136_no_secret_in_logs() {
    let (capture, _guard) = LogCapture::install();
    let mock = Rfc2136Mock::start(canary_seed()).await;
    let ctx = context();
    let good = client_with(&mock, CANARY_KEY, CANARY_SECRET, &ctx);
    let badsig = client_with(&mock, KEY, CANARY_SECRET, &ctx);

    assert_eq!(add(&good, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        add(&badsig, "v2").await.unwrap_err().kind(),
        ErrorKind::Auth
    );
    mock.control().push(Fault::any().rcode(SERVFAIL).times(3));
    assert_eq!(
        add(&good, "v3").await.unwrap_err().kind(),
        ErrorKind::Transient
    );
    // A zone transfer of several messages, one with a forged MAC, one refused for the key.
    mock.control().add_record(soa_record());
    mock.control().transfer_records_per_message(1);
    assert_eq!(list(&good).await.unwrap().rrsets.len(), 2);
    mock.control()
        .push(Fault::on(Op::Query).transfer_corrupt_mac(1));
    assert_eq!(list(&good).await.unwrap_err().kind(), ErrorKind::Protocol);
    assert_eq!(list(&badsig).await.unwrap_err().kind(), ErrorKind::Auth);

    let entries = capture.entries();
    let events: Vec<_> = entries
        .iter()
        .filter(|e| e.target == "zonewright::rfc2136" && !e.span)
        .collect();
    assert!(events.len() >= 5, "{}", capture.text());
    for event in &events {
        let mut names = event.names();
        names.sort_unstable();
        let allowed = ["attempt", "elapsed_ms", "message", "op", "rcode"];
        assert!(
            names.iter().all(|n| allowed.contains(n)),
            "unexpected field in {event}"
        );
        assert!(event.field("op").is_some() && event.field("elapsed_ms").is_some());
        assert!(event.field("attempt").is_some(), "no attempt in {event}");
    }
    // The add that met three SERVFAIL answers was tried three times.
    assert!(events.iter().any(|e| e.field("attempt") == Some("3")));
    assert!(events.iter().any(|e| e.field("rcode") == Some("2")));
    assert!(events.iter().any(|e| e.field("rcode") == Some("0")));
    assert!(events.iter().any(|e| e.field("op") == Some("transfer")));
    let text = capture.text();
    let mut secrets = secret_spellings(CANARY_SECRET);
    secrets.extend(mac_spellings(&mock.control().calls()));
    assert_no_spelling("the log", &text, &secrets);
    assert_clean("the log", &text, &[]);
    // No TXT value reaches the log either.
    for value in ["v1", "v2", "v3"] {
        assert!(!text.contains(value), "the log holds a TXT value: {text}");
    }
}

// ---- Invariants (design section 12.3) ----------------------------------------------------------

/// A name in another zone, a name that merely ends with the zone's text, and a name in a sibling
/// zone are refused before any request.
#[tokio::test]
async fn rfc2136_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    let cases = [
        (zone(), dn("_acme-challenge.example.net")),
        (zone(), dn("_acme-challenge.badexample.org")),
        (dn("a.example.org"), dn("_acme-challenge.b.example.org")),
    ];
    for (zone, name) in cases {
        let err = client
            .add_txt_value(&zone, &name, &txt("v1"), None)
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NameOutsideZone, "{err:?}");
        let err = client
            .remove_txt_value(&zone, &name, &txt("v1"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NameOutsideZone, "{err:?}");
    }
    assert!(mock.control().calls().is_empty());
}

#[tokio::test]
async fn rfc2136_add_is_idempotent() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "v2").await.unwrap(), AddOutcome::Appended);
    let before = updates(&mock);
    assert_eq!(
        add(&client, "v2").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        updates(&mock),
        before,
        "no write for a value already present"
    );
    assert_eq!(mock.control().txt(NAME_DOT), ["v1", "v2"]);
    // Every add was "add this RR" (class IN), never a deletion.
    for (class, rtype, _, _) in update_records(&mock) {
        assert_eq!((class, rtype), (1, TYPE_TXT));
    }
}

/// Removing an absent value next to a foreign one writes nothing; adding and removing our value
/// leaves the foreign value and its TTL as they were, also when the foreign value appears
/// between our read and our write.
#[tokio::test]
async fn rfc2136_never_removes_foreign_value() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_txt(NAME_DOT, "foreign", 600);
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(updates(&mock), 0);
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    // The added record joins with the existing RRset's TTL (design section 3.6).
    assert_eq!(
        ttls(&mock),
        [("foreign".to_owned(), 600), ("ours".to_owned(), 600)]
    );
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(ttls(&mock), [("foreign".to_owned(), 600)]);
    assert_eq!(
        control.rrset_deletes(),
        0,
        "an RRset is never deleted whole"
    );

    // A foreign value added by another writer right before our add reaches the server.
    control.push(Fault::on_write().foreign_txt(NAME_DOT, "late-foreign"));
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Appended);
    assert_eq!(control.txt(NAME_DOT), ["foreign", "late-foreign", "ours"]);
    // And one added right before our removal survives it.
    control.push(Fault::on_write().foreign_txt(NAME_DOT, "later-foreign"));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert_eq!(
        control.txt(NAME_DOT),
        ["foreign", "late-foreign", "later-foreign"]
    );
    // Every deletion named exactly our RDATA with class NONE (RFC 2136 section 2.5.4).
    for (class, _, ttl, rdata) in update_records(&mock) {
        if class != 1 {
            assert_eq!((class, ttl), (254, 0));
            assert_eq!(rdata, txt_rdata(b"ours"));
        }
    }
    assert_eq!(control.rrset_deletes(), 0);
}

#[tokio::test]
async fn rfc2136_remove_last_value_deletes_rrset() {
    let (mock, client) = setup().await;
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().txt(NAME_DOT).is_empty());
    // The RRset went away because its last RR was deleted, not by an RRset deletion.
    assert_eq!(mock.control().rrset_deletes(), 0);
}

#[tokio::test]
async fn rfc2136_remove_is_idempotent() {
    let (mock, client) = setup().await;
    add(&client, "v1").await.unwrap();
    add(&client, "v2").await.unwrap();
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    let before = updates(&mock);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(updates(&mock), before, "no write for a value not present");
    assert_eq!(
        remove(&client, "v2").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(
        remove(&client, "v2").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert!(mock.control().txt(NAME_DOT).is_empty());
}

/// Two clients sharing a context: the second add waits for the first, whose write the mock
/// delays, and then sees its value.
#[tokio::test]
async fn rfc2136_concurrent_adds_are_serialized() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let ctx = context();
    let a = Arc::new(client_with(&mock, KEY, STANDARD_SECRET, &ctx));
    let b = Arc::new(client_with(&mock, KEY, STANDARD_SECRET, &ctx));
    mock.control()
        .push(Fault::on_write().delay(Duration::from_millis(300)));
    let (ra, rb) = tokio::join!(add(a.as_ref(), "va"), add(b.as_ref(), "vb"));
    let mut outcomes = [ra.unwrap(), rb.unwrap()];
    outcomes.sort_by_key(|o| format!("{o:?}"));
    assert_eq!(outcomes, [AddOutcome::Appended, AddOutcome::Created]);
    assert_eq!(mock.control().txt(NAME_DOT), ["va", "vb"]);
    // Serialized: read, write, read, write.
    let ops = ops_without_probes(&mock);
    assert_eq!(ops, [Op::Query, Op::Update, Op::Query, Op::Update]);
}

/// Design sections 5.3 and 11.3: the messages of this client are idempotent at the server, so
/// they get at most 3 attempts after a connection failure, a lost answer or SERVFAIL, and
/// exactly one when the server refused them. Counted exactly.
#[tokio::test]
async fn rfc2136_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // A refusal is final: one update per operation.
    for (rcode, kind) in [
        (REFUSED, ErrorKind::Forbidden),
        (NOTAUTH, ErrorKind::ZoneNotFound),
        (FORMERR, ErrorKind::Rejected),
        (NXDOMAIN, ErrorKind::Rejected),
    ] {
        control.clear_calls();
        control.push(Fault::on_write().rcode(rcode));
        let err = add(&client, "v1").await.unwrap_err();
        assert_eq!(err.kind(), kind, "{rcode}: {err:?}");
        assert_eq!(updates(&mock), 1, "add, rcode {rcode}");

        control.add_txt(NAME_DOT, "v1", 60);
        control.clear_calls();
        control.push(Fault::on_write().rcode(rcode));
        let err = remove(&client, "v1").await.unwrap_err();
        assert_eq!(err.kind(), kind, "{rcode}: {err:?}");
        assert_eq!(updates(&mock), 1, "remove, rcode {rcode}");
        remove(&client, "v1").await.unwrap();
    }
    // A forged or garbled answer is not repeated either.
    control.clear_calls();
    control.push(Fault::on_write().corrupt_mac());
    assert_eq!(
        add(&client, "v1").await.unwrap_err().kind(),
        ErrorKind::Protocol
    );
    assert_eq!(updates(&mock), 1);
    remove(&client, "v1").await.unwrap();

    // SERVFAIL three times: three attempts, then `Transient`.
    control.clear_calls();
    control.push(Fault::on_write().rcode(SERVFAIL).times(3));
    let err = add(&client, "v1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Transient, "{err:?}");
    assert_eq!(updates(&mock), 3);
    assert!(control.txt(NAME_DOT).is_empty());

    // An answer lost after the server applied the add: the repeat is ignored as a duplicate
    // (RFC 2136 section 2.5.1) and the outcome is still right.
    control.clear_calls();
    control.push(Fault::on_write().drop_reply());
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(updates(&mock), 2);
    assert_eq!(control.txt(NAME_DOT), ["v1"]);

    // The same for a deletion whose answer is lost.
    control.clear_calls();
    control.push(Fault::on_write().drop_reply());
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(updates(&mock), 2);
    assert!(control.txt(NAME_DOT).is_empty());
    assert_eq!(control.rrset_deletes(), 0);
}

#[tokio::test]
async fn rfc2136_unsupported_operations_send_nothing() {
    let (mock, client) = setup().await;
    // The protocol has no listing of zones.
    match client.list_zones().await.map(drop).unwrap_err() {
        Error::Unsupported { provider, .. } => assert_eq!(provider, ProviderId::Rfc2136),
        other => panic!("expected Unsupported, got {other:?}"),
    }
    // Pseudo-types have no type code; SOA is read-only.
    let alias = RrSet::new(
        name(),
        RecordType::ALIAS,
        None,
        [RecordData::parse(RecordType::ALIAS, "target.example.org.").unwrap()],
    )
    .unwrap();
    let soa = RrSet::new(
        zone(),
        RecordType::SOA,
        None,
        [rd(RecordType::SOA, SOA_TEXT)],
    )
    .unwrap();
    let errors = [
        client
            .get_rrset(&zone(), &name(), RecordType::ALIAS)
            .await
            .map(drop)
            .unwrap_err(),
        client
            .set_rrset(&zone(), &alias, Expect::Any)
            .await
            .map(drop)
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &name(), RecordType::ANAME, Expect::Any)
            .await
            .map(drop)
            .unwrap_err(),
        client
            .set_rrset(&zone(), &soa, Expect::Any)
            .await
            .map(drop)
            .unwrap_err(),
        client
            .delete_rrset(&zone(), &zone(), RecordType::SOA, Expect::Any)
            .await
            .map(drop)
            .unwrap_err(),
    ];
    for err in errors {
        assert_eq!(err.kind(), ErrorKind::UnsupportedRecordType, "{err:?}");
    }
    // Query and meta types are refused by every operation.
    for code in [41, 251, 252, 255] {
        let err = client
            .get_rrset(&zone(), &name(), RecordType::from_code(code))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{code}: {err:?}");
    }
    assert!(mock.control().calls().is_empty());
}

// ---- TXT records -------------------------------------------------------------------------------

#[tokio::test]
async fn rfc2136_single_value_lifecycle() {
    let (mock, client) = setup().await;
    let control = mock.control();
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
    assert!(control.txt(NAME_DOT).is_empty());
    assert_eq!(control.rrset_deletes(), 0);
    // Every answer verified; the only non-NOERROR answer is the first read's NXDOMAIN.
    let calls = control.calls();
    assert!(calls.iter().all(|c| c.tsig_error == 0));
    assert!(
        calls
            .iter()
            .all(|c| c.rcode == Some(0) || (c.op == Op::Query && c.rcode == Some(NXDOMAIN)))
    );
}

#[tokio::test]
async fn rfc2136_other_types_at_the_name_are_untouched() {
    let (mock, client) = setup().await;
    let a = MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_A,
        ttl: 300,
        rdata: vec![192, 0, 2, 1],
    };
    mock.control().add_record(a.clone());
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(mock.control().records(NAME_DOT), [a]);
}

/// Values travel as RDATA, so every value can be written: spaces, quotes, backslashes, non-ASCII
/// octets, more than 255 octets (several character-strings), and the empty value.
#[tokio::test]
async fn rfc2136_any_txt_value_round_trips() {
    let (mock, client) = setup().await;
    let long: Vec<u8> = (0..600u32).map(|i| b'a' + (i % 26) as u8).collect();
    let values = [
        Txt::new("v=spf1 mx -all").unwrap(),
        Txt::new("quote \" and \\ backslash").unwrap(),
        Txt::new("ключ".as_bytes()).unwrap(),
        Txt::new(vec![0u8, 1, 255]).unwrap(),
        Txt::new(long.clone()).unwrap(),
        Txt::new("").unwrap(),
    ];
    for value in &values {
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), value, None)
                .await
                .unwrap(),
            if value == &values[0] {
                AddOutcome::Created
            } else {
                AddOutcome::Appended
            }
        );
        assert_eq!(
            client
                .add_txt_value(&zone(), &name(), value, None)
                .await
                .unwrap(),
            AddOutcome::AlreadyPresent
        );
    }
    let stored = mock.control().records(NAME_DOT);
    assert_eq!(stored.len(), values.len());
    assert!(
        stored
            .iter()
            .any(|r| r.rdata.len() == 600 + 3 && r.rdata[0] == 255)
    );
    for value in &values {
        client
            .remove_txt_value(&zone(), &name(), value)
            .await
            .unwrap();
    }
    assert!(mock.control().records(NAME_DOT).is_empty());
    // The size of one message bounds a value, before any request.
    mock.control().clear_calls();
    let huge = Txt::new(vec![b'x'; 65_000]).unwrap();
    let err = client
        .add_txt_value(&zone(), &name(), &huge, None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert!(mock.control().calls().is_empty());
}

/// A value stored with other character-string boundaries is the same value: it is found, and
/// it is removed with the RDATA exactly as the server returned it.
#[tokio::test]
async fn rfc2136_value_split_differently_is_matched() {
    let (mock, client) = setup().await;
    mock.control().add_record(MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_TXT,
        ttl: 60,
        rdata: b"\x02ab\x01c".to_vec(),
    });
    assert_eq!(
        add(&client, "abc").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    assert_eq!(
        remove(&client, "abc").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(mock.control().records(NAME_DOT).is_empty());
    assert_eq!(
        update_records(&mock),
        [(254, TYPE_TXT, 0, b"\x02ab\x01c".to_vec())]
    );
}

/// A record whose RDATA is not valid TXT data is a foreign value: never equal to ours, never
/// deleted.
#[tokio::test]
async fn rfc2136_malformed_record_is_left_alone() {
    let (mock, client) = setup().await;
    let odd = MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_TXT,
        ttl: 60,
        rdata: b"\x05ab".to_vec(),
    };
    mock.control().add_record(odd.clone());
    assert_eq!(
        remove(&client, "ab").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(add(&client, "ab").await.unwrap(), AddOutcome::Appended);
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(mock.control().records(NAME_DOT), [odd]);
}

/// Only TXT records of class IN owned by exactly the name count: a record a server adds for
/// another owner (the target of a CNAME) or of another class is not a value at the name.
#[tokio::test]
async fn rfc2136_answers_for_other_names_are_ignored() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(Fault::on(Op::Query).extra_answer(
        "target.example.org.",
        TYPE_TXT,
        1,
        &txt_rdata(b"ours"),
    ));
    assert_eq!(add(&client, "ours").await.unwrap(), AddOutcome::Created);
    control.push(Fault::on(Op::Query).extra_answer(NAME_DOT, TYPE_TXT, 3, &txt_rdata(b"other")));
    assert_eq!(
        remove(&client, "other").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    control.push(Fault::on(Op::Query).extra_answer(NAME_DOT, 5, 1, b"\x01x\x00"));
    assert_eq!(
        remove(&client, "ours").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert!(control.txt(NAME_DOT).is_empty());
}

#[tokio::test]
async fn rfc2136_ttl_policy() {
    let (mock, client) = setup().await;
    // A new RRset: the configured TTL, or the caller's.
    add(&client, "v1").await.unwrap();
    assert_eq!(ttls(&mock), [("v1".to_owned(), DEFAULT_TTL)]);
    remove(&client, "v1").await.unwrap();
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("v2"),
            Some(RrsetTtl::from_secs(120).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(ttls(&mock), [("v2".to_owned(), 120)]);
    // An existing RRset keeps its TTL; the caller's TTL is for a new one only.
    client
        .add_txt_value(
            &zone(),
            &name(),
            &txt("v3"),
            Some(RrsetTtl::from_secs(3600).unwrap()),
        )
        .await
        .unwrap();
    assert_eq!(
        ttls(&mock),
        [("v2".to_owned(), 120), ("v3".to_owned(), 120)]
    );
    // Every TTL the protocol carries (RFC 2181 section 8) is accepted for a new RRset, beyond
    // the range of the `ttl` setting.
    for (owner, secs) in [("z0.example.org", 0), ("zmax.example.org", 2_147_483_647)] {
        client
            .add_txt_value(
                &zone(),
                &dn(owner),
                &txt("v4"),
                Some(RrsetTtl::from_secs(secs).unwrap()),
            )
            .await
            .unwrap();
        assert_eq!(mock.control().records(&format!("{owner}."))[0].ttl, secs);
    }
    // The configured TTL.
    let mut config = settings(&mock, KEY);
    config.ttl = RrsetTtl::from_secs(300).unwrap();
    let custom = Rfc2136::new(config, credentials(STANDARD_SECRET), &context()).unwrap();
    custom
        .add_txt_value(&zone(), &dn("x.example.org"), &txt("v5"), None)
        .await
        .unwrap();
    assert_eq!(mock.control().records("x.example.org.")[0].ttl, 300);
}

#[tokio::test]
async fn rfc2136_hmac_sha512_key() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let mut config = settings(&mock, KEY_NAME_512.trim_end_matches('.'));
    config.algorithm = "hmac-sha512".to_owned();
    let client = Rfc2136::new(config, credentials(STANDARD_SECRET_512), &context()).unwrap();
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(mock.control().txt(NAME_DOT), ["v1"]);
    assert_eq!(mock.control().calls()[0].request_mac.len(), 64);
}

/// An `hmac-sha384` key (RFC 8945 section 6, table 3): a TXT value is added and removed, each
/// request carries the 48-octet MAC, and the signed answers verify.
#[tokio::test]
async fn rfc2136_hmac_sha384_key() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let mut config = settings(&mock, KEY_NAME_384.trim_end_matches('.'));
    config.algorithm = "hmac-sha384".to_owned();
    let client = Rfc2136::new(config, credentials(STANDARD_SECRET_384), &context()).unwrap();
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    assert_eq!(add(&client, "v2").await.unwrap(), AddOutcome::Appended);
    assert_eq!(mock.control().txt(NAME_DOT), ["v1", "v2"]);
    assert_eq!(remove(&client, "v1").await.unwrap(), RemoveOutcome::Removed);
    assert_eq!(mock.control().txt(NAME_DOT), ["v2"]);
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    let calls = mock.control().calls();
    assert!(!calls.is_empty());
    for call in &calls {
        assert_eq!(call.request_mac.len(), 48, "{call:?}");
        assert_eq!(call.tsig_error, 0, "{call:?}");
    }
    // The same secret under the SHA-512 key name: the server's key has another algorithm.
    let mut config = settings(&mock, KEY_NAME_512.trim_end_matches('.'));
    config.algorithm = "hmac-sha384".to_owned();
    let mismatched = Rfc2136::new(config, credentials(STANDARD_SECRET_384), &context()).unwrap();
    assert_eq!(
        add(&mismatched, "v3").await.unwrap_err().kind(),
        ErrorKind::Auth
    );
    assert_eq!(mock.control().txt(NAME_DOT), ["v2"]);
}

/// A server ignores the add of a TXT record at a name that holds a CNAME and still answers
/// NOERROR (RFC 2136 section 3.4.2.2). The add carries the prerequisite "no CNAME RRset"
/// (section 2.4.3), so it is `Rejected` instead of a `Created` for nothing; with read access, on
/// the blind path, and when the CNAME appears between the read and the write. A removal finds no
/// TXT value and writes nothing.
#[tokio::test]
async fn rfc2136_add_next_to_a_cname_is_rejected() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let cname = MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_CNAME,
        ttl: 300,
        rdata: b"\x06target\x07example\x03org\x00".to_vec(),
    };
    control.add_record(cname.clone());
    let err = add(&client, "v1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert!(err.to_string().contains("CNAME"), "{err}");
    assert_eq!((queries(&mock), updates(&mock)), (1, 1));
    let calls = control.calls();
    let update = calls
        .iter()
        .find(|c| c.op == Op::Update && !c.updates.is_empty())
        .unwrap();
    assert_eq!(update.prereqs.len(), 1);
    let prereq = &update.prereqs[0];
    assert_eq!(
        (prereq.name.as_str(), prereq.rtype, prereq.class, prereq.ttl),
        (NAME_DOT, TYPE_CNAME, 254, 0)
    );
    assert!(prereq.rdata.is_empty());
    assert_eq!(control.records(NAME_DOT), std::slice::from_ref(&cname));

    // Removal: no TXT value at the name, nothing written.
    control.clear_calls();
    assert_eq!(
        remove(&client, "v1").await.unwrap(),
        RemoveOutcome::NotPresent
    );
    assert_eq!(updates(&mock), 0);

    // The blind path.
    control.refuse_queries(true);
    assert_eq!(
        add(&client, "v1").await.unwrap_err().kind(),
        ErrorKind::Rejected
    );
    assert_eq!(control.records(NAME_DOT), std::slice::from_ref(&cname));
    control.refuse_queries(false);

    // A CNAME created by another writer between the read and the write: the server evaluates
    // the prerequisite with the update.
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(Fault::on_write().foreign_record(cname.clone()));
    assert_eq!(
        add(&client, "v0").await.unwrap_err().kind(),
        ErrorKind::Rejected
    );
    assert_eq!((queries(&mock), updates(&mock)), (1, 1));
    assert_eq!(control.records(NAME_DOT), [cname]);
}

/// A replacement of an rrset at a name that also holds a CNAME carries the prerequisite "no CNAME
/// RRset" (RFC 2136 section 2.4.3): a server would apply the deletion of the rrset and ignore the
/// adds next to the CNAME (section 3.4.2.2), leaving the name without the rrset and answering
/// NOERROR. A server answers a query whose type it holds with that rrset alone, so only the
/// prerequisite catches it; here the CNAME appears between the read and the write. The update is
/// refused as a whole and the rrset stays. When the read shows the CNAME, nothing is sent.
#[tokio::test]
async fn rfc2136_replace_next_to_a_cname_is_rejected() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let cname = MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_CNAME,
        ttl: 300,
        rdata: b"\x06target\x07example\x03org\x00".to_vec(),
    };
    let old = MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_TXT,
        ttl: 300,
        rdata: txt_rdata(b"old"),
    };
    control.add_record(old.clone());
    control.push(Fault::on_write().foreign_record(cname.clone()));
    let wanted = rrset(NAME, RecordType::TXT, None, &["\"new\""]);
    let err = set(&client, &wanted, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert!(err.to_string().contains("CNAME"), "{err}");
    assert_eq!(
        err.provider_code()
            .map(|c| c.as_str().to_owned())
            .as_deref(),
        Some("YXRRSET")
    );
    assert!(!err.maybe_applied());
    assert_eq!((queries(&mock), updates(&mock)), (1, 1));
    let calls = control.calls();
    let update = calls
        .iter()
        .find(|c| c.op == Op::Update && !c.updates.is_empty())
        .unwrap();
    assert!(
        update.prereqs.iter().any(|p| (
            p.name.as_str(),
            p.rtype,
            p.class,
            p.ttl,
            p.rdata.is_empty()
        ) == (NAME_DOT, TYPE_CNAME, 254, 0, true)),
        "{:?}",
        update.prereqs
    );
    assert_eq!(control.records(NAME_DOT), [old.clone(), cname.clone()]);

    // The CNAME is in the answer to the read: the client's own refusal, nothing sent.
    control.clear_calls();
    let err = set(&client, &wanted, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(updates(&mock), 0);
    assert_eq!(control.records(NAME_DOT), [old, cname]);
}

// ---- Blind writes (design section 3.5) ---------------------------------------------------------

/// A server that lets the key update but refuses its queries: the change is sent without a read
/// and the outcome is `Accepted`, never a guessed `Created` or `Removed`.
#[tokio::test]
async fn rfc2136_works_when_queries_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_txt(NAME_DOT, "foreign", 600);
    control.refuse_queries(true);
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Accepted);
    assert_eq!(control.txt(NAME_DOT), ["AAA", "foreign"]);
    // Without a read the add carries the configured TTL (design section 3.6).
    assert_eq!(update_records(&mock)[0].2, DEFAULT_TTL);
    assert_eq!(
        remove(&client, "AAA").await.unwrap(),
        RemoveOutcome::Accepted
    );
    assert_eq!(control.txt(NAME_DOT), ["foreign"]);
    // A blind removal of a value that is not there deletes nothing else.
    assert_eq!(
        remove(&client, "absent").await.unwrap(),
        RemoveOutcome::Accepted
    );
    assert_eq!(control.txt(NAME_DOT), ["foreign"]);
    assert_eq!(control.rrset_deletes(), 0);
}

// ---- Answers that are not trusted --------------------------------------------------------------

/// An answer that is not correctly signed with the key, or does not match the request, is
/// `Protocol` and is not repeated.
#[tokio::test]
async fn rfc2136_forged_or_mismatched_answers_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    for (label, fault) in [
        ("unsigned", Fault::on(Op::Query).unsigned()),
        ("corrupt mac", Fault::on(Op::Query).corrupt_mac()),
        ("other key", Fault::on(Op::Query).other_key()),
        ("time outside fudge", Fault::on(Op::Query).time_offset(1000)),
        ("wrong id", Fault::on(Op::Query).wrong_id()),
        ("wrong question", Fault::on(Op::Query).wrong_question()),
        ("missing question", Fault::on(Op::Query).omit_question()),
        ("qr clear", Fault::on(Op::Query).clear_qr()),
        ("tc set", Fault::on(Op::Query).set_tc()),
        ("short length prefix", Fault::on(Op::Query).short_length()),
    ] {
        control.clear_calls();
        control.push(fault);
        let err = add(&client, "v1").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Protocol, "{label}: {err:?}");
        assert_eq!(
            control.calls().len(),
            1,
            "{label}: not repeated, nothing written"
        );
    }
    // The same for the answer to an update: the value may be written, but no success is
    // reported on an unverified answer.
    for (value, fault) in [
        ("v2", Fault::on_write().unsigned()),
        ("v3", Fault::on_write().corrupt_mac()),
        ("v4", Fault::on_write().wrong_question()),
    ] {
        control.push(fault);
        assert_eq!(
            add(&client, value).await.unwrap_err().kind(),
            ErrorKind::Protocol
        );
    }
    // An update answer may leave the zone section empty (RFC 2136 section 3.8).
    control.push(Fault::on_write().omit_question());
    assert_eq!(add(&client, "v5").await.unwrap(), AddOutcome::Appended);
}

/// An unsigned answer to a signed request is refused, except NOTAUTH and REFUSED: a forged
/// NXDOMAIN cannot turn a removal into `NotPresent` (RFC 8945 section 5.4). An unsigned NOTAUTH
/// or REFUSED is the server's refusal, unverified (Knot DNS and PowerDNS send them, observed on
/// 2026-12-08, `tests/rfc2136_servers.rs`): `Error::Auth`, never the
/// blind path of a refused read, and the error of an update answered so says that the update
/// may have been applied.
#[tokio::test]
async fn rfc2136_unsigned_error_answers_are_refused() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_txt(NAME_DOT, "AAA", 60);
    control.push(Fault::on(Op::Query).rcode(NXDOMAIN).unsigned());
    let err = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(control.txt(NAME_DOT), ["AAA"]);
    assert_eq!(updates(&mock), 0);
    for (rcode, kind) in [(REFUSED, ErrorKind::Auth), (NOTAUTH, ErrorKind::Auth)] {
        control.push(Fault::on(Op::Query).rcode(rcode).unsigned());
        let err = add(&client, "BBB").await.unwrap_err();
        assert_eq!(err.kind(), kind, "{rcode}: {err:?}");
        assert!(!err.maybe_applied(), "{rcode}: {err:?}");
    }
    assert_eq!(
        updates(&mock),
        0,
        "an unsigned REFUSED does not lead to a blind write"
    );
    for (rcode, kind) in [(REFUSED, ErrorKind::Auth), (NOTAUTH, ErrorKind::Auth)] {
        control.push(Fault::on_write().rcode(rcode).unsigned());
        let err = add(&client, "CCC").await.unwrap_err();
        assert_eq!(err.kind(), kind, "{rcode}: {err:?}");
        assert!(err.maybe_applied(), "{rcode}: unverified: {err:?}");
    }
    control.push(Fault::on(Op::Update).rcode(NOTAUTH).unsigned());
    let err = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth, "{err:?}");
    control.push(Fault::on(Op::Update).rcode(NOERROR).unsigned());
    let err = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(control.txt(NAME_DOT), ["AAA"]);
}

/// An answer without AA does not come from an authority for the zone: an empty one must not
/// make a removal `NotPresent`.
#[tokio::test]
async fn rfc2136_non_authoritative_answer_is_zone_not_found() {
    let (mock, client) = setup().await;
    mock.control().add_txt(NAME_DOT, "AAA", 60);
    mock.control().push(Fault::on(Op::Query).clear_aa());
    let err = remove(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
    assert_eq!(updates(&mock), 0);
    assert_eq!(mock.control().txt(NAME_DOT), ["AAA"]);
}

// ---- Server errors -----------------------------------------------------------------------------

#[tokio::test]
async fn rfc2136_tsig_errors_are_auth_errors() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let ctx = context();
    // Wrong secret: BADSIG.
    let wrong = client_with(&mock, KEY, b"wrong-secret-wrong-secret-wrong!", &ctx);
    let err = add(&wrong, "AAA").await.unwrap_err();
    assert!(
        matches!(&err, Error::Auth { detail, .. } if detail.as_str().contains("BADSIG")),
        "{err:?}"
    );
    // Unknown key name: BADKEY.
    let nobody = client_with(&mock, "nobody", STANDARD_SECRET, &ctx);
    let err = nobody.check(&[zone()]).await.unwrap_err();
    assert!(
        matches!(&err, Error::Auth { detail, .. } if detail.as_str().contains("BADKEY")),
        "{err:?}"
    );
    // The key's algorithm differs from the server's: BADKEY as well.
    let mut config = settings(&mock, KEY);
    config.algorithm = "hmac-sha512".to_owned();
    let other_alg = Rfc2136::new(config, credentials(STANDARD_SECRET), &ctx).unwrap();
    assert_eq!(
        remove(&other_alg, "AAA").await.unwrap_err().kind(),
        ErrorKind::Auth
    );
    // The server's clock is beyond the fudge: BADTIME, with the clock hint.
    mock.control().clock_skew(1000);
    let client = client_with(&mock, KEY, STANDARD_SECRET, &ctx);
    let err = add(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(&err, Error::Auth { detail, .. } if detail.as_str().contains("BADTIME")
            && detail.as_str().contains("clock")),
        "{err:?}"
    );
    assert!(mock.control().txt(NAME_DOT).is_empty(), "nothing written");
    // TSIG errors are final: one request each.
    assert!(mock.control().calls().iter().all(|c| c.tsig_error != 0));
    assert_eq!(mock.control().calls().len(), 4);
}

#[tokio::test]
async fn rfc2136_servfail_is_retried_and_refused_update_is_forbidden() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(Fault::on_write().rcode(SERVFAIL));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(control.txt(NAME_DOT), ["AAA"]);
    assert_eq!(updates(&mock), 2, "one repeat after SERVFAIL");
    control.push(Fault::on(Op::Query).rcode(SERVFAIL).times(2));
    assert_eq!(
        add(&client, "AAA").await.unwrap(),
        AddOutcome::AlreadyPresent
    );
    control.push(Fault::on_write().rcode(REFUSED));
    let err = add(&client, "BBB").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden, "{err:?}");
    assert_eq!(control.txt(NAME_DOT), ["AAA"]);
    control.push(Fault::on_write().rcode(FORMERR));
    let err = remove(&client, "AAA").await.unwrap_err();
    assert!(
        matches!(&err, Error::Rejected { status: None, detail, .. }
            if detail.as_str().contains("FORMERR")),
        "{err:?}"
    );
    // A query answered other than NOERROR, NXDOMAIN, REFUSED, NOTAUTH or SERVFAIL.
    control.push(Fault::on(Op::Query).rcode(FORMERR));
    assert_eq!(
        add(&client, "BBB").await.unwrap_err().kind(),
        ErrorKind::Rejected
    );
}

#[tokio::test]
async fn rfc2136_foreign_zone() {
    let (mock, client) = setup().await;
    let other = dn("other.org");
    // The query for a name outside every zone is refused, the update NOTAUTH.
    let err = client
        .add_txt_value(&other, &dn("_acme-challenge.other.org"), &txt("AAA"), None)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
    // NOTAUTH on the query itself.
    mock.control().push(Fault::on(Op::Query).rcode(NOTAUTH));
    assert_eq!(
        add(&client, "AAA").await.unwrap_err().kind(),
        ErrorKind::ZoneNotFound
    );
    // NOTZONE on the update: the server sees the name outside the zone.
    mock.control().push(Fault::on_write().rcode(10));
    assert_eq!(
        add(&client, "AAA").await.unwrap_err().kind(),
        ErrorKind::NameOutsideZone
    );
    assert!(mock.control().txt(NAME_DOT).is_empty());
}

/// A refusal the server decided by its RCODE carries the RCODE's mnemonic (RFC 2136 section 2.2)
/// as the provider code, or its decimal number where that table names none; the kind does not
/// change. A refusal mapped to another kind (REFUSED is `Forbidden`, a TSIG error `Auth`) and a
/// refusal the client decides from its own read carry none.
#[tokio::test]
async fn rfc2136_refusal_carries_the_rcode() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let code = |err: &Error| err.provider_code().map(|c| c.as_str().to_owned());
    for (rcode, expected) in [(FORMERR, "FORMERR"), (4, "NOTIMP"), (11, "11"), (15, "15")] {
        control.push(Fault::on_write().rcode(rcode));
        let err = add(&client, "AAA").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Rejected, "{rcode}: {err:?}");
        assert_eq!(code(&err).as_deref(), Some(expected), "{rcode}: {err:?}");
    }
    // REFUSED is `Forbidden`, and a TSIG error `Auth`: neither carries a code.
    control.push(Fault::on_write().rcode(REFUSED));
    let err = add(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden, "{err:?}");
    assert_eq!(code(&err), None);
    control.push(Fault::on_write().rcode(NOTAUTH).tsig_error(BADSIG));
    let err = add(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth, "{err:?}");
    assert_eq!(code(&err), None);
    // The CNAME guard of create fails with YXRRSET.
    control.add_record(MockRecord {
        name: NAME_DOT.to_owned(),
        rtype: TYPE_CNAME,
        ttl: 300,
        rdata: b"\x06target\x07example\x03org\x00".to_vec(),
    });
    control.refuse_queries(true);
    let err = add(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(code(&err).as_deref(), Some("YXRRSET"), "{err:?}");
    control.refuse_queries(false);
    // The same CNAME seen by the read of a record-level write: the client's own refusal.
    let err = set(
        &client,
        &rrset(NAME, RecordType::TXT, None, &["\"x\""]),
        Expect::Any,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(code(&err), None, "{err:?}");
}

// ---- Connections -------------------------------------------------------------------------------

/// Reserve a loopback port without listening. Another mock cannot acquire it during a retry.
fn refused_socket() -> tokio::net::TcpSocket {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    socket
}

fn unreachable_client(socket: &tokio::net::TcpSocket) -> Rfc2136 {
    // A bound, non-listening socket can silently drop SYNs on macOS. Leave room for
    // all three attempts inside SLOW even when the kernel sends no immediate refusal.
    let mut options = ContextOptions::default();
    options.loopback_only = true;
    options.connect_timeout = Duration::from_secs(1);
    let config = Rfc2136Config::new(socket.local_addr().unwrap().to_string(), KEY.to_owned());
    Rfc2136::new(
        config,
        credentials(STANDARD_SECRET),
        &Context::new(options).unwrap(),
    )
    .unwrap()
}

#[tokio::test]
async fn rfc2136_connection_failures_are_retried_and_bounded() {
    let (mock, client) = setup().await;
    let control = mock.control();
    // A connection closed without an answer, or an answer cut short: repeated, then success.
    control.push(Fault::on(Op::Query).close());
    control.push(Fault::on(Op::Query).truncate());
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
    assert_eq!(queries(&mock), 3);
    // Three in a row: `Transient`, after exactly three attempts.
    control.clear_calls();
    control.push(Fault::on_write().truncate().times(3));
    assert_eq!(
        add(&client, "BBB").await.unwrap_err().kind(),
        ErrorKind::Transient
    );
    assert_eq!(updates(&mock), 3);
    // A server that does not listen.
    let closed = refused_socket();
    let nowhere = unreachable_client(&closed);
    let err = add(&nowhere, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Transient, "{err:?}");
}

/// What a failed call says about its write (`Error::maybe_applied`): nothing may have been
/// applied when the query fails, when no connection can be made or when the server refuses the
/// update, with an RCODE or with a TSIG error whose MAC verifies; the outcome is unknown when
/// the update gets no answer, a cut answer, SERVFAIL, an answer that does not verify, or the
/// unsigned BADKEY or BADSIG answer, which cannot be verified.
#[tokio::test]
async fn rfc2136_failed_call_says_whether_the_update_may_have_been_applied() {
    let (mock, client) = setup().await;
    let control = mock.control();

    // The query fails with all its attempts: no update was sent.
    control.push(Fault::on(Op::Query).close().times(3));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
    assert_eq!(updates(&mock), 0);

    // A server that does not listen: nothing can have reached it.
    let closed = refused_socket();
    let nowhere = unreachable_client(&closed);
    let e = add(&nowhere, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // The server refuses the update.
    control.push(Fault::on_write().rcode(REFUSED));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Forbidden, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // So is a TSIG error the server reports in an answer whose MAC verifies.
    control.push(Fault::on_write().rcode(NOTAUTH).tsig_error(BADSIG));
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // BADKEY or BADSIG with an empty MAC is the same error, but nothing verifies that the
    // server sent it: the update may have been applied.
    for error in [BADKEY, BADSIG] {
        control.push(
            Fault::on_write()
                .rcode(NOTAUTH)
                .tsig_error(error)
                .empty_mac(),
        );
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
        assert!(e.maybe_applied(), "{error}: {e:?}");
    }
    // The same answer to the query, before any update, has no flag.
    control.push(
        Fault::on(Op::Query)
            .rcode(NOTAUTH)
            .tsig_error(BADSIG)
            .empty_mac(),
    );
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Auth, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // The update gets no answer, a cut answer or SERVFAIL with every attempt.
    for fault in [
        Fault::on_write().close().times(3),
        Fault::on_write().truncate().times(3),
        Fault::on_write().rcode(SERVFAIL).times(3),
    ] {
        control.push(fault);
        let e = add(&client, "AAA").await.unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert!(e.maybe_applied(), "{e:?}");
        // A cut answer comes after the server applied the update.
        remove(&client, "AAA").await.unwrap();
    }

    // The answer to the update does not verify: it cannot be interpreted, and the server had
    // applied the update.
    control.push(Fault::on_write().corrupt_mac());
    let e = add(&client, "AAA").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(e.maybe_applied(), "{e:?}");
    // The same answer to the query, before any update, has no flag.
    control.push(Fault::on(Op::Query).corrupt_mac());
    let e = add(&client, "BBB").await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Protocol, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");

    // `check` sends an update that holds a prerequisite and no change: a failure of it has no
    // flag either.
    control.push(Fault::on(Op::Update).truncate().times(3));
    let e = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
    assert!(!e.maybe_applied(), "{e:?}");
}

#[tokio::test]
async fn rfc2136_slow_server_times_out() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let client = client_with(&mock, KEY, STANDARD_SECRET, &context_with_timeout(200));
    mock.control().push(
        Fault::on(Op::Query)
            .delay(Duration::from_millis(800))
            .times(3),
    );
    let started = std::time::Instant::now();
    let err = add(&client, "AAA").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Transient, "{err:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    // The mock logs a request when its delay ends; wait for the last one.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert_eq!(queries(&mock), 3);
    // One slow answer is repeated and then succeeds.
    mock.control()
        .push(Fault::on(Op::Query).delay(Duration::from_millis(800)));
    assert_eq!(add(&client, "AAA").await.unwrap(), AddOutcome::Created);
}

// ---- check -------------------------------------------------------------------------------------

#[tokio::test]
async fn rfc2136_check_reports_zones() {
    let (mock, client) = setup().await;
    let report = client.check(&[zone(), dn("other.org")]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones[0].found && report.zones[0].detail.is_none());
    assert!(!report.zones[1].found);
    assert!(
        report.zones[1]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("NOTAUTH")
    );
    // A zone the key may not update.
    mock.control().push(Fault::on(Op::Update).rcode(REFUSED));
    let report = client.check(&[zone()]).await.unwrap();
    assert!(!report.zones[0].found);
    assert!(
        report.zones[0]
            .detail
            .as_ref()
            .unwrap()
            .as_str()
            .contains("REFUSED")
    );
    // The check changes nothing: an update whose only content is a prerequisite.
    let calls = mock.control().calls();
    assert!(calls.iter().all(|c| c.updates.is_empty()));
    assert!(
        calls
            .iter()
            .all(|c| c.prereqs.len() == 1 && c.prereqs[0].class == 255)
    );
    assert!(mock.control().records("example.org.").is_empty());
}

/// SERVFAIL to the query of `check(&[])` is repeated and then `Transient`, never a report.
#[tokio::test]
async fn rfc2136_check_without_zones_servfail_is_transient() {
    let (mock, client) = setup().await;
    mock.control()
        .push(Fault::on(Op::Query).rcode(SERVFAIL).times(3));
    let err = tokio::time::timeout(SLOW, client.check(&[]))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Transient, "{err:?}");
    assert_eq!(queries(&mock), 3);
}

/// A signed answer that reports a TSIG error under an RCODE other than NOTAUTH contradicts RFC
/// 8945 sections 5.2.1 to 5.2.3, where every TSIG error a server reports carries RCODE 9
/// (NOTAUTH): it is `Protocol`, neither a success nor an `Auth` error, and it is not repeated.
#[tokio::test]
async fn rfc2136_tsig_error_without_notauth_is_protocol() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(Fault::on_write().rcode(NOERROR).tsig_error(BADSIG));
    let err = add(&client, "v1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(updates(&mock), 1);
    control.push(Fault::on(Op::Query).rcode(NOERROR).tsig_error(BADTIME));
    assert_eq!(
        client.check(&[]).await.unwrap_err().kind(),
        ErrorKind::Protocol
    );
}

/// A NOTAUTH answer that reports a TSIG error other than an unsigned BADKEY or BADSIG is honored
/// only when its MAC verifies against the request MAC (RFC 8945 sections 5.2.3, 5.3.2 and 5.4).
/// With a corrupted MAC it is `Protocol`, not `Auth`, and it is not repeated.
#[tokio::test]
async fn rfc2136_tsig_error_with_a_bad_mac_is_protocol() {
    /// TSIG error BADTRUNC (RFC 8945 section 3).
    const BADTRUNC: u16 = 22;
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(
        Fault::on_write()
            .rcode(NOTAUTH)
            .tsig_error(BADTIME)
            .corrupt_mac(),
    );
    let err = add(&client, "v1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(updates(&mock), 1);
    control.push(
        Fault::on_write()
            .rcode(NOTAUTH)
            .tsig_error(BADTRUNC)
            .corrupt_mac(),
    );
    let err = add(&client, "v1").await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(updates(&mock), 2);
    let before = queries(&mock);
    control.push(
        Fault::on(Op::Query)
            .rcode(NOTAUTH)
            .tsig_error(BADTIME)
            .corrupt_mac(),
    );
    let err = client.check(&[]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert_eq!(queries(&mock), before + 1);
    assert!(mock.control().txt(NAME_DOT).is_empty(), "nothing written");
}

/// Without zones, `check` still exercises the key: a signed query whose answer is verified.
#[tokio::test]
async fn rfc2136_check_exercises_the_credentials() {
    let (mock, client) = setup().await;
    let report = client.check(&[]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(report.zones.is_empty());
    assert_eq!(queries(&mock), 1);
    let wrong = client_with(&mock, KEY, b"wrong-secret-wrong-secret-wrong!", &context());
    assert_eq!(wrong.check(&[]).await.unwrap_err().kind(), ErrorKind::Auth);
    assert_eq!(
        wrong.check(&[zone()]).await.unwrap_err().kind(),
        ErrorKind::Auth
    );
    // The mock answers the query for the root REFUSED. Unsigned, as Knot DNS 3.4.6 answers it
    // whatever the key (observed on 2026-12-08), it proves nothing: the key is not verified.
    // Any other unsigned answer is refused.
    mock.control().push(Fault::on(Op::Query).unsigned());
    let report = client.check(&[]).await.unwrap();
    assert!(!report.credentials_verified);
    assert!(report.zones.is_empty());
    mock.control()
        .push(Fault::on(Op::Query).rcode(NOERROR).unsigned());
    assert_eq!(
        client.check(&[]).await.unwrap_err().kind(),
        ErrorKind::Protocol
    );
}

/// Knot DNS answers an update of a zone it does not serve, and a request with a key it does not
/// accept, NOTAUTH without a TSIG record (observed with 3.4.6 on 2026-12-08): such a zone is not
/// found, and when no zone got a signed answer, `check` is `Error::Auth`.
#[tokio::test]
async fn rfc2136_check_with_unsigned_notauth() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.push(Fault::on(Op::Update).rcode(NOTAUTH).unsigned());
    let report = client.check(&[dn("other.org"), zone()]).await.unwrap();
    assert!(report.credentials_verified);
    assert!(!report.zones[0].found);
    assert!(report.zones[1].found);
    let detail = report.zones[0].detail.as_ref().unwrap().as_str().to_owned();
    assert!(detail.contains("without signing"), "{detail}");
    control.push(Fault::on(Op::Update).rcode(NOTAUTH).unsigned());
    let err = client.check(&[zone()]).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Auth, "{err:?}");
}

// ---- Configuration -----------------------------------------------------------------------------

#[tokio::test]
async fn rfc2136_config_validation() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let ctx = context();
    let good = b64(STANDARD_SECRET);
    let cases: Vec<(serde_json::Value, String, &str)> = vec![
        (serde_json::json!({}), "not base64!".to_owned(), "base64"),
        (serde_json::json!({}), b64(b"short"), "at least 16"),
        (
            serde_json::json!({ "algorithm": "hmac-md5" }),
            good.clone(),
            "algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512",
        ),
        // A truncated variant of a supported algorithm is not accepted (RFC 8945 section 6,
        // table 3, lists it under its own name).
        (
            serde_json::json!({ "algorithm": "hmac-sha384-192" }),
            good.clone(),
            "algorithm must be hmac-sha256, hmac-sha384 or hmac-sha512",
        ),
        (serde_json::json!({ "server": "" }), good.clone(), "server"),
        (
            serde_json::json!({ "server": "127.0.0.1:0" }),
            good.clone(),
            "server",
        ),
        (
            serde_json::json!({ "key_name": "bad key" }),
            good.clone(),
            "key_name",
        ),
        (serde_json::json!({ "ttl": 0 }), good.clone(), "ttl"),
        (serde_json::json!({ "ttl": 86401 }), good.clone(), "ttl"),
        (
            serde_json::json!({ "max_transfer_mib": 0 }),
            good.clone(),
            "max_transfer_mib",
        ),
        (
            serde_json::json!({ "max_transfer_mib": 1025 }),
            good.clone(),
            "max_transfer_mib",
        ),
        // The context refuses anything but loopback addresses.
        (
            serde_json::json!({ "server": "ns1.example.org" }),
            good.clone(),
            "loopback",
        ),
        (
            serde_json::json!({ "server": "localhost:53" }),
            good.clone(),
            "loopback",
        ),
        (
            serde_json::json!({ "server": "192.0.2.1" }),
            good.clone(),
            "loopback",
        ),
    ];
    for (extra, secret, needle) in cases {
        let mut settings = serde_json::json!({ "server": mock.server(), "key_name": KEY });
        for (k, v) in extra.as_object().unwrap() {
            settings[k] = v.clone();
        }
        let credentials = serde_json::json!({ "secret": secret }).to_string();
        let err = AnyProvider::from_json(
            ProviderId::Rfc2136,
            &settings.to_string(),
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Config, "{needle}: {err:?}");
        assert!(err.to_string().contains(needle), "{needle}: {err}");
        assert!(!err.to_string().contains(&secret));
    }
    // Missing keys, unknown keys, malformed credentials.
    for (settings, credentials, needle) in [
        (
            r#"{"key_name":"k"}"#,
            format!(r#"{{"secret":"{good}"}}"#),
            "server",
        ),
        (
            &format!(r#"{{"server":"{}"}}"#, mock.server()) as &str,
            format!(r#"{{"secret":"{good}"}}"#),
            "key_name",
        ),
        (
            &format!(
                r#"{{"server":"{}","key_name":"k","extra":1}}"#,
                mock.server()
            ),
            format!(r#"{{"secret":"{good}"}}"#),
            "unknown keys",
        ),
        (
            &format!(r#"{{"server":"{}","key_name":"k"}}"#, mock.server()),
            r#"{"password":"x"}"#.to_owned(),
            "secret",
        ),
    ] {
        let err = AnyProvider::from_json(
            ProviderId::Rfc2136,
            settings,
            &SecretString::from(credentials),
            &ctx,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Config);
        assert!(err.to_string().contains(needle), "{needle}: {err}");
    }
    // `null` for the optional keys means the default; IPv6 loopback is a loopback address.
    let settings = format!(
        r#"{{"server":"{}","key_name":"{KEY}","algorithm":null,"ttl":null,"max_transfer_mib":null}}"#,
        mock.server()
    );
    let client = AnyProvider::from_json(
        ProviderId::Rfc2136,
        &settings,
        &SecretString::from(format!(r#"{{"secret":"{good}"}}"#)),
        &ctx,
    )
    .unwrap();
    assert_eq!(client.id(), ProviderId::Rfc2136);
    assert_eq!(add(&client, "v1").await.unwrap(), AddOutcome::Created);
    let v6 = Rfc2136Config::new("[::1]:53".to_owned(), KEY.to_owned());
    assert!(Rfc2136::new(v6, credentials(STANDARD_SECRET), &ctx).is_ok());
    // Without `loopback_only` a host name is accepted (and resolved only when used).
    let open = Context::new(ContextOptions::default()).unwrap();
    let host = Rfc2136Config::new("ns1.example.org:5353".to_owned(), KEY.to_owned());
    let client = Rfc2136::new(host, credentials(STANDARD_SECRET), &open).unwrap();
    let debug = format!("{client:?}");
    assert!(debug.contains("ns1.example.org:5353") && debug.contains(KEY));
    assert!(!ProviderId::Rfc2136.meta().verified);
}

// ---- Record level (design sections 3.4, 11.3 and 12.3) -----------------------------------------

/// An SOA value for the apex.
const SOA_TEXT: &str = "ns1.example.org. admin.example.org. 2026111401 7200 3600 1209600 300";

fn rd(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

fn rrset(name: &str, rtype: RecordType, ttl: Option<u32>, texts: &[&str]) -> RrSet {
    RrSet::new(
        dn(name),
        rtype,
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        texts.iter().map(|t| rd(rtype, t)),
    )
    .unwrap()
}

fn wire(rtype: RecordType, text: &str) -> Vec<u8> {
    rd(rtype, text).to_wire(rtype).unwrap()
}

/// A record as the mock holds it.
fn mock_record(name: &str, rtype: RecordType, ttl: u32, text: &str) -> MockRecord {
    MockRecord {
        name: format!("{}.", name.trim_end_matches('.')),
        rtype: rtype.code().unwrap(),
        ttl,
        rdata: wire(rtype, text),
    }
}

async fn get(
    client: &impl Provider,
    name: &str,
    rtype: RecordType,
) -> Result<Option<RrSet>, Error> {
    tokio::time::timeout(SLOW, client.get_rrset(&zone(), &dn(name), rtype))
        .await
        .expect("the operation is bounded")
}

async fn set(client: &impl Provider, set: &RrSet, expect: Expect<'_>) -> Result<SetOutcome, Error> {
    tokio::time::timeout(SLOW, client.set_rrset(&zone(), set, expect))
        .await
        .expect("the operation is bounded")
}

async fn delete(
    client: &impl Provider,
    name: &str,
    rtype: RecordType,
    expect: Expect<'_>,
) -> Result<DeleteOutcome, Error> {
    tokio::time::timeout(SLOW, client.delete_rrset(&zone(), &dn(name), rtype, expect))
        .await
        .expect("the operation is bounded")
}

/// The RDATA the mock holds for `name` and `rtype`, sorted, with the TTLs.
fn stored(mock: &Rfc2136Mock, name: &str, rtype: RecordType) -> Vec<(Vec<u8>, u32)> {
    let mut out: Vec<(Vec<u8>, u32)> = mock
        .control()
        .records_of(
            &format!("{}.", name.trim_end_matches('.')),
            rtype.code().unwrap(),
        )
        .into_iter()
        .map(|r| (r.rdata, r.ttl))
        .collect();
    out.sort();
    out
}

/// The update calls received so far.
/// The UPDATEs that change something (see [`updates`]).
fn update_calls(mock: &Rfc2136Mock) -> Vec<Call> {
    mock.control()
        .calls()
        .into_iter()
        .filter(|c| c.op == Op::Update && !c.updates.is_empty())
        .collect()
}

/// Every type the record model has a canonical form for, plus a type without one, through set,
/// get and an identical set: at the apex where the type allows it, at a wildcard name, at an IDN
/// name, below the apex as a delegation (NS), with a long TXT value and with multi-value sets.
/// What the server stores is the wire form of the requested values, and a value read back is
/// canonical and equal to the requested one, also where the server compressed names inside the
/// RDATA (MX, NS, CNAME, PTR at names that share a suffix with the question).
#[tokio::test]
async fn rfc2136_record_round_trips() {
    let (mock, client) = setup().await;
    let long = format!("\"{}\"", "x".repeat(600));
    let idn = dn("пример.example.org");
    let idn = idn.as_str().to_owned();
    let cases: Vec<(String, RecordType, Option<u32>, Vec<String>)> = [
        (
            "rt.example.org",
            RecordType::A,
            Some(300),
            vec!["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        ),
        (
            "rt.example.org",
            RecordType::AAAA,
            None,
            vec!["2001:db8::1"],
        ),
        ("example.org", RecordType::A, None, vec!["192.0.2.80"]),
        (
            "example.org",
            RecordType::MX,
            Some(3600),
            vec!["10 mail.example.org.", "20 mx.example.net."],
        ),
        (
            "example.org",
            RecordType::TXT,
            None,
            vec!["\"v=spf1 mx -all\"", "\"quote \\\" and \\\\\""],
        ),
        (
            "example.org",
            RecordType::CAA,
            None,
            vec!["0 issue \"ca.example.net\""],
        ),
        (
            "example.org",
            RecordType::HTTPS,
            None,
            vec!["1 . alpn=\"h2\""],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            vec!["0 5 5060 sip.example.org.", "0 0 0 ."],
        ),
        (
            "alias.example.org",
            RecordType::CNAME,
            None,
            vec!["target.alias.example.org."],
        ),
        (
            "ptr.example.org",
            RecordType::PTR,
            None,
            vec!["host.ptr.example.org."],
        ),
        (
            "_443._tcp.example.org",
            RecordType::TLSA,
            None,
            vec!["3 1 1 0a1b2c3d4e5f"],
        ),
        (
            "ssh.example.org",
            RecordType::SSHFP,
            None,
            vec!["4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],
        ),
        (
            "svc.example.org",
            RecordType::SVCB,
            None,
            vec!["1 . alpn=\"h2,h3\" port=8443"],
        ),
        (
            "dname.example.org",
            RecordType::DNAME,
            None,
            vec!["other.example.net."],
        ),
        (
            "child.example.org",
            RecordType::NS,
            None,
            vec!["ns1.child.example.org.", "ns2.example.net."],
        ),
        ("*.example.org", RecordType::A, None, vec!["192.0.2.10"]),
        (
            "unknown.example.org",
            RecordType::from_code(65_280),
            None,
            vec!["\\# 3 010203"],
        ),
    ]
    .into_iter()
    .map(|(n, t, ttl, v)| {
        (
            n.to_owned(),
            t,
            ttl,
            v.into_iter().map(str::to_owned).collect(),
        )
    })
    .chain([(
        idn.clone(),
        RecordType::TXT,
        None,
        vec![long.clone(), "\"second\"".to_owned()],
    )])
    .collect();
    for (name, rtype, ttl, texts) in &cases {
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        let wanted = rrset(name, *rtype, *ttl, &texts);
        assert_eq!(
            set(&client, &wanted, Expect::Absent).await.unwrap(),
            SetOutcome::Created,
            "{name} {rtype}"
        );
        let read = get(&client, name, *rtype).await.unwrap().unwrap();
        let ttl = ttl.unwrap_or(DEFAULT_TTL);
        assert_eq!(
            read,
            wanted
                .clone()
                .with_ttl(Some(RrsetTtl::from_secs(ttl).unwrap())),
            "{name}"
        );
        assert!(read.records().iter().all(RecordData::is_canonical));
        let mut expected: Vec<(Vec<u8>, u32)> =
            texts.iter().map(|t| (wire(*rtype, t), ttl)).collect();
        expected.sort();
        assert_eq!(stored(&mock, name, *rtype), expected, "{name} {rtype}");
        // The same set again writes nothing.
        mock.control().clear_calls();
        assert_eq!(
            set(&client, &wanted, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{name} {rtype}"
        );
        assert_eq!(updates(&mock), 0);
        // A replacement keeps the RDATA of the records that stay exactly as the server holds
        // it: the prerequisite naming them matches.
        let mut more = texts.clone();
        let extra = match *rtype {
            t if t == RecordType::A => Some("192.0.2.99"),
            t if t == RecordType::MX => Some("30 mail.example.org."),
            t if t == RecordType::NS => Some("ns3.child.example.org."),
            t if t == RecordType::TXT => Some("\"third\""),
            _ => None,
        };
        if let Some(extra) = extra {
            more.push(extra);
            let bigger = rrset(name, *rtype, None, &more);
            assert_eq!(
                set(&client, &bigger, Expect::Matches(&read)).await.unwrap(),
                SetOutcome::Replaced,
                "{name} {rtype}"
            );
            let again = get(&client, name, *rtype).await.unwrap().unwrap();
            assert!(again.same_records(&bigger));
            assert_eq!(again.ttl(), Some(RrsetTtl::from_secs(ttl).unwrap()));
        }
    }
    // Everything at once is still there: no operation touched another name or type.
    for (name, rtype, _, texts) in &cases {
        let read = get(&client, name, *rtype).await.unwrap().unwrap();
        for text in texts {
            assert!(read.contains(&rd(*rtype, text)), "{name} {rtype}");
        }
    }
    assert_eq!(mock.control().name_deletes(), 0);
}

/// `Expect::Absent` on an existing set, `Expect::Matches` on a changed, a missing or a
/// differently timed set: `PreconditionFailed`, and no update is sent.
#[tokio::test]
async fn rfc2136_failed_expectation_is_precondition_failed() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(mock_record(
        "e.example.org",
        RecordType::A,
        300,
        "192.0.2.1",
    ));
    let current = rrset("e.example.org", RecordType::A, Some(300), &["192.0.2.1"]);
    let wanted = rrset("e.example.org", RecordType::A, None, &["192.0.2.2"]);
    let changed = rrset("e.example.org", RecordType::A, None, &["192.0.2.3"]);
    let other_ttl = rrset("e.example.org", RecordType::A, Some(600), &["192.0.2.1"]);
    let missing = rrset("f.example.org", RecordType::A, None, &["192.0.2.1"]);
    let cases = [
        set(&client, &wanted, Expect::Absent).await,
        set(&client, &wanted, Expect::Matches(&changed)).await,
        set(&client, &wanted, Expect::Matches(&other_ttl)).await,
        set(&client, &missing, Expect::Matches(&missing)).await,
    ];
    for result in cases {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PreconditionFailed);
    }
    let deletes = [
        delete(
            &client,
            "e.example.org",
            RecordType::A,
            Expect::Matches(&changed),
        )
        .await,
        delete(
            &client,
            "e.example.org",
            RecordType::A,
            Expect::Matches(&other_ttl),
        )
        .await,
        delete(
            &client,
            "f.example.org",
            RecordType::A,
            Expect::Matches(&missing),
        )
        .await,
    ];
    for result in deletes {
        assert_eq!(result.unwrap_err().kind(), ErrorKind::PreconditionFailed);
    }
    assert_eq!(updates(&mock), 0);
    assert_eq!(
        stored(&mock, "e.example.org", RecordType::A),
        [(vec![192, 0, 2, 1], 300)]
    );
    // The matching expectation passes, without a TTL and with the right one.
    let without_ttl = current.clone().with_ttl(None);
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&without_ttl))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let now = rrset("e.example.org", RecordType::A, Some(300), &["192.0.2.2"]);
    assert_eq!(
        delete(
            &client,
            "e.example.org",
            RecordType::A,
            Expect::Matches(&now)
        )
        .await
        .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// The messages: `Absent` travels as "RRset does not exist" plus the CNAME guard, `Matches` and
/// every write to an existing set as "RRset exists (value dependent)" with the RRs as the server
/// holds them, then "delete an RRset" and the adds, in one update; `Any` creates and replaces;
/// a delete names the set as read and deletes the RRset; "delete all RRsets from a name" is
/// never sent.
#[tokio::test]
async fn rfc2136_record_messages() {
    let (mock, client) = setup().await;
    let a = RecordType::A;
    let n = "m.example.org";
    let first = rrset(n, a, None, &["192.0.2.1", "192.0.2.2"]);
    assert_eq!(
        set(&client, &first, Expect::Any).await.unwrap(),
        SetOutcome::Created
    );
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 1);
    let prereqs: Vec<(u16, u16, u32, usize)> = calls[0]
        .prereqs
        .iter()
        .map(|p| (p.class, p.rtype, p.ttl, p.rdata.len()))
        .collect();
    assert_eq!(
        prereqs,
        [(CLASS_NONE, 1, 0, 0), (CLASS_NONE, TYPE_CNAME, 0, 0)]
    );
    assert!(
        calls[0]
            .updates
            .iter()
            .all(|u| u.class == CLASS_IN && u.ttl == DEFAULT_TTL)
    );
    assert_eq!(calls[0].updates.len(), 2);

    mock.control().clear_calls();
    let second = rrset(n, a, Some(120), &["192.0.2.2", "192.0.2.3"]);
    assert_eq!(
        set(&client, &second, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 1);
    // The RRs as read, value dependent, and "no CNAME RRset" (RFC 2136 section 2.4.3).
    let (cname_guard, as_read): (Vec<_>, Vec<_>) =
        calls[0].prereqs.iter().partition(|p| p.rtype == TYPE_CNAME);
    let mut prereq_rdata: Vec<Vec<u8>> = as_read.iter().map(|p| p.rdata.clone()).collect();
    prereq_rdata.sort();
    assert_eq!(prereq_rdata, [vec![192, 0, 2, 1], vec![192, 0, 2, 2]]);
    assert!(
        as_read
            .iter()
            .all(|p| p.class == CLASS_IN && p.ttl == 0 && p.rtype == 1)
    );
    let cname_guard: Vec<(u16, u32, usize)> = cname_guard
        .iter()
        .map(|p| (p.class, p.ttl, p.rdata.len()))
        .collect();
    assert_eq!(cname_guard, [(CLASS_NONE, 0, 0)]);
    let updates_sent: Vec<(u16, u32, Vec<u8>)> = calls[0]
        .updates
        .iter()
        .map(|u| (u.class, u.ttl, u.rdata.clone()))
        .collect();
    assert_eq!(
        updates_sent,
        [
            (CLASS_ANY, 0, vec![]),
            (CLASS_IN, 120, vec![192, 0, 2, 2]),
            (CLASS_IN, 120, vec![192, 0, 2, 3]),
        ]
    );
    assert_eq!(
        stored(&mock, n, a),
        [(vec![192, 0, 2, 2], 120), (vec![192, 0, 2, 3], 120)]
    );

    // A set without a TTL keeps the TTL of the existing set.
    let third = rrset(n, a, None, &["192.0.2.4"]);
    assert_eq!(
        set(&client, &third, Expect::Matches(&second))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, n, a), [(vec![192, 0, 2, 4], 120)]);

    mock.control().clear_calls();
    assert_eq!(
        delete(&client, n, a, Expect::Any).await.unwrap(),
        DeleteOutcome::Deleted
    );
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].prereqs.len(), 1);
    assert_eq!(
        (calls[0].prereqs[0].class, calls[0].prereqs[0].rdata.clone()),
        (CLASS_IN, vec![192, 0, 2, 4])
    );
    let deletion: Vec<(u16, u16)> = calls[0]
        .updates
        .iter()
        .map(|u| (u.class, u.rtype))
        .collect();
    assert_eq!(deletion, [(CLASS_ANY, 1)]);
    assert!(stored(&mock, n, a).is_empty());
    // A missing set: `NotPresent`, nothing written; `Absent` has no meaning for a delete.
    mock.control().clear_calls();
    assert_eq!(
        delete(&client, n, a, Expect::Any).await.unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!(updates(&mock), 0);
    assert_eq!(
        delete(&client, n, a, Expect::Absent)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(queries(&mock), 1);
    assert_eq!(mock.control().name_deletes(), 0);
}

/// A change by another writer between the read and the update fails the update's prerequisite
/// and is not overwritten: the layer reads again and decides on the new state (`Expect::Any`
/// goes ahead, `Matches` and `Absent` fail); a second change in between is `Conflict`.
#[tokio::test]
async fn rfc2136_record_concurrent_change_is_conflict() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = RecordType::A;
    let n = "c.example.org";
    let mine = rrset(n, a, None, &["192.0.2.1"]);
    // Created by someone else after the read: YXRRSET, read again, `Absent` fails.
    control.push(Fault::on_write().foreign_record(mock_record(n, a, 600, "192.0.2.9")));
    assert_eq!(
        set(&client, &mine, Expect::Absent)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PreconditionFailed
    );
    assert_eq!((queries(&mock), updates(&mock)), (2, 1));
    assert_eq!(stored(&mock, n, a), [(vec![192, 0, 2, 9], 600)]);
    let foreign = rrset(n, a, Some(600), &["192.0.2.9"]);
    // Changed after the read: NXRRSET, read again, `Matches` fails and nothing is lost.
    control.clear_calls();
    control.push(Fault::on_write().foreign_record(mock_record(n, a, 600, "192.0.2.8")));
    assert_eq!(
        set(&client, &mine, Expect::Matches(&foreign))
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::PreconditionFailed
    );
    assert_eq!((queries(&mock), updates(&mock)), (2, 1));
    assert_eq!(stored(&mock, n, a).len(), 2);
    // `Any`: the second attempt writes on the new state.
    control.clear_calls();
    control.push(Fault::on_write().foreign_record(mock_record(n, a, 600, "192.0.2.7")));
    assert_eq!(
        set(&client, &mine, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!((queries(&mock), updates(&mock)), (2, 2));
    assert_eq!(stored(&mock, n, a), [(vec![192, 0, 2, 1], 600)]);
    // Two changes, one before each update: `Conflict`, and the other writer's state stands.
    control.clear_calls();
    control.push(Fault::on_write().foreign_record(mock_record(n, a, 600, "192.0.2.6")));
    control.push(Fault::on_write().foreign_record(mock_record(n, a, 600, "192.0.2.4")));
    assert_eq!(
        set(&client, &rrset(n, a, None, &["192.0.2.5"]), Expect::Any)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::Conflict
    );
    assert_eq!((queries(&mock), updates(&mock)), (2, 2));
    assert_eq!(
        stored(&mock, n, a),
        [
            (vec![192, 0, 2, 1], 600),
            (vec![192, 0, 2, 4], 600),
            (vec![192, 0, 2, 6], 600)
        ]
    );
    // A delete whose set changed in between: read again, then delete the new set.
    control.clear_calls();
    control.push(Fault::on_write().foreign_delete(&format!("{n}."), 1));
    assert_eq!(
        delete(&client, n, a, Expect::Any).await.unwrap(),
        DeleteOutcome::NotPresent
    );
    assert_eq!((queries(&mock), updates(&mock)), (2, 1));
    assert_eq!(mock.control().name_deletes(), 0);
}

/// Record-level updates are conditional and sent exactly once whatever the failure (design
/// section 5.3): SERVFAIL, a connection closed before or after the server applied the update, a
/// refusal, a TSIG error, a forged answer. Counted exactly. A repeat of the call converges.
#[tokio::test]
async fn rfc2136_record_writes_are_sent_once() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let a = RecordType::A;
    let n = "w.example.org";
    let wanted = rrset(n, a, None, &["192.0.2.1"]);
    let faults: [(Fault, ErrorKind); 7] = [
        (Fault::on_write().rcode(SERVFAIL), ErrorKind::Transient),
        (Fault::on_write().close(), ErrorKind::Transient),
        (Fault::on_write().truncate(), ErrorKind::Transient),
        (Fault::on_write().rcode(REFUSED), ErrorKind::Forbidden),
        (Fault::on_write().rcode(NOTAUTH), ErrorKind::ZoneNotFound),
        (
            Fault::on_write().rcode(NOTAUTH).tsig_error(BADSIG),
            ErrorKind::Auth,
        ),
        (Fault::on_write().corrupt_mac(), ErrorKind::Protocol),
    ];
    for (fault, kind) in faults.clone() {
        control.clear_calls();
        control.push(fault);
        let err = set(&client, &wanted, Expect::Any).await.unwrap_err();
        assert_eq!(err.kind(), kind, "set: {err:?}");
        assert_eq!(updates(&mock), 1, "set: {kind:?}");
        // A truncated or forged answer comes after the server applied the update.
        delete(&client, n, a, Expect::Any).await.unwrap();
    }
    set(&client, &wanted, Expect::Any).await.unwrap();
    for (fault, kind) in faults {
        control.clear_calls();
        control.push(fault);
        let err = delete(&client, n, a, Expect::Any).await.unwrap_err();
        assert_eq!(err.kind(), kind, "delete: {err:?}");
        assert_eq!(updates(&mock), 1, "delete: {kind:?}");
        // Keep the set for the next case.
        set(&client, &wanted, Expect::Any).await.unwrap();
    }
    // An answer lost after the server applied the update: `Transient`, and the repeat sees the
    // new state.
    control.clear_calls();
    control.push(Fault::on_write().drop_reply());
    let other = rrset(n, a, None, &["192.0.2.2"]);
    assert_eq!(
        set(&client, &other, Expect::Any).await.unwrap_err().kind(),
        ErrorKind::Transient
    );
    assert_eq!(updates(&mock), 1);
    assert_eq!(
        set(&client, &other, Expect::Any).await.unwrap(),
        SetOutcome::Unchanged
    );
    control.clear_calls();
    control.push(Fault::on_write().drop_reply());
    assert_eq!(
        delete(&client, n, a, Expect::Any).await.unwrap_err().kind(),
        ErrorKind::Transient
    );
    assert_eq!(updates(&mock), 1);
    assert_eq!(
        delete(&client, n, a, Expect::Any).await.unwrap(),
        DeleteOutcome::NotPresent
    );
    // Reads are repeated as every query is.
    control.clear_calls();
    control.push(Fault::on(Op::Query).rcode(SERVFAIL).times(2));
    assert_eq!(get(&client, n, a).await.unwrap(), None);
    assert_eq!(queries(&mock), 3);
}

/// Other names, and other types at the same name, are untouched by every record operation.
#[tokio::test]
async fn rfc2136_record_operations_leave_other_sets_alone() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let n = "o.example.org";
    let others = [
        mock_record(n, RecordType::TXT, 600, "\"keep\""),
        mock_record(n, RecordType::AAAA, 600, "2001:db8::5"),
        mock_record("x.o.example.org", RecordType::A, 600, "192.0.2.50"),
        mock_record("example.org", RecordType::A, 600, "192.0.2.51"),
        mock_record("p.example.org", RecordType::A, 600, "192.0.2.52"),
    ];
    for record in &others {
        control.add_record(record.clone());
    }
    let a = RecordType::A;
    set(&client, &rrset(n, a, None, &["192.0.2.1"]), Expect::Absent)
        .await
        .unwrap();
    set(
        &client,
        &rrset(n, a, Some(90), &["192.0.2.2", "192.0.2.3"]),
        Expect::Any,
    )
    .await
    .unwrap();
    delete(&client, n, a, Expect::Any).await.unwrap();
    let mut left = control.all_records();
    left.sort_by(|x, y| (&x.name, x.rtype, &x.rdata).cmp(&(&y.name, y.rtype, &y.rdata)));
    let mut expected = others.to_vec();
    expected.sort_by(|x, y| (&x.name, x.rtype, &x.rdata).cmp(&(&y.name, y.rtype, &y.rdata)));
    assert_eq!(left, expected);
    assert_eq!(control.name_deletes(), 0);
}

/// `set_rrset` of SOA is refused (`update_soa` writes it), and so is a write of the apex NS set
/// under `Expect::Any` and its delete: before any request. Both can be read.
#[tokio::test]
async fn rfc2136_record_soa_and_apex_ns_refusals() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(mock_record("example.org", RecordType::SOA, 3600, SOA_TEXT));
    control.add_record(mock_record(
        "example.org",
        RecordType::NS,
        3600,
        "ns1.example.org.",
    ));
    control.add_record(mock_record(
        "example.org",
        RecordType::NS,
        3600,
        "ns2.example.net.",
    ));
    let ns = rrset("example.org", RecordType::NS, None, &["ns3.example.org."]);
    // The apex NS set is writable since 0.5, only under `Expect::Matches` (design section 3.4);
    // a delete stays `InvalidInput`.
    for expect in [Expect::Any, Expect::Absent] {
        let err = set(&client, &ns, expect).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    }
    let err = delete(&client, "example.org", RecordType::NS, Expect::Any)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    let soa = rrset("example.org", RecordType::SOA, None, &[SOA_TEXT]);
    assert_eq!(
        set(&client, &soa, Expect::Any).await.unwrap_err().kind(),
        ErrorKind::UnsupportedRecordType
    );
    assert!(control.calls().is_empty());
    let read = get(&client, "example.org", RecordType::SOA)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, soa.with_ttl(Some(RrsetTtl::from_secs(3600).unwrap())));
    let read = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read.records().len(), 2);
    assert_eq!(updates(&mock), 0);
}

/// The TTL range of the capabilities is the protocol's, 0 to 2^31 - 1 (RFC 2181 section 8): the
/// bounds and a delegation's 172800 are accepted; the configured TTL for a new set.
#[tokio::test]
async fn rfc2136_record_ttl_bounds() {
    let (mock, client) = setup().await;
    assert!(Ttl::from_secs(2_147_483_648).is_err());
    for ttl in [0, 1, 86_400, 86_401, 172_800, 2_147_483_647] {
        let wanted = rrset("t.example.org", RecordType::A, Some(ttl), &["192.0.2.1"]);
        set(&client, &wanted, Expect::Any).await.unwrap();
        assert_eq!(
            stored(&mock, "t.example.org", RecordType::A),
            [(vec![192, 0, 2, 1], ttl)]
        );
    }
    let mut config = settings(&mock, KEY);
    config.ttl = RrsetTtl::from_secs(300).unwrap();
    let custom = Rfc2136::new(config, credentials(STANDARD_SECRET), &context()).unwrap();
    let wanted = rrset("u.example.org", RecordType::A, None, &["192.0.2.1"]);
    set(&custom, &wanted, Expect::Absent).await.unwrap();
    assert_eq!(
        stored(&mock, "u.example.org", RecordType::A),
        [(vec![192, 0, 2, 1], 300)]
    );
}

/// RFC 2136 section 3.4.2.2: a server silently ignores a non-CNAME record added at a CNAME and a
/// CNAME added next to other data. The client refuses the first when its read saw the CNAME,
/// guards both with prerequisites, and never reports such an update as done.
#[tokio::test]
async fn rfc2136_record_cname_rules() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let c = "cn.example.org";
    control.add_record(mock_record(
        c,
        RecordType::CNAME,
        300,
        "target.example.org.",
    ));
    // Another type at a CNAME: refused after the read, no update.
    let a = rrset(c, RecordType::A, None, &["192.0.2.1"]);
    for expect in [Expect::Any, Expect::Absent] {
        let err = set(&client, &a, expect).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    }
    assert_eq!(updates(&mock), 0);
    // A CNAME created between the read and the update: the guard fails (YXRRSET), the second
    // read sees it, and the client refuses.
    let d = "cd.example.org";
    control.push(Fault::on_write().foreign_record(mock_record(
        d,
        RecordType::CNAME,
        300,
        "t.example.org.",
    )));
    let err = set(
        &client,
        &rrset(d, RecordType::A, None, &["192.0.2.1"]),
        Expect::Any,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert!(stored(&mock, d, RecordType::A).is_empty());
    // A CNAME next to other data: "name is not in use" fails (YXDOMAIN), nothing changes.
    let e = "ce.example.org";
    control.add_record(mock_record(e, RecordType::TXT, 300, "\"data\""));
    control.clear_calls();
    let cname = rrset(e, RecordType::CNAME, None, &["target.example.org."]);
    let err = set(&client, &cname, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(err.provider_code().map(|c| c.as_str()), Some("YXDOMAIN"));
    assert_eq!(updates(&mock), 1);
    let prereqs: Vec<(u16, u16)> = update_calls(&mock)[0]
        .prereqs
        .iter()
        .map(|p| (p.class, p.rtype))
        .collect();
    assert_eq!(prereqs, [(CLASS_NONE, TYPE_CNAME), (CLASS_NONE, TYPE_ANY)]);
    assert!(stored(&mock, e, RecordType::CNAME).is_empty());
    // A CNAME replaced by another: one update, and it is in place.
    let replaced = rrset(c, RecordType::CNAME, None, &["other.example.org."]);
    assert_eq!(
        set(&client, &replaced, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        get(&client, c, RecordType::CNAME)
            .await
            .unwrap()
            .unwrap()
            .records(),
        replaced.records()
    );
    // At a CNAME name a read of another type finds nothing, and its delete is `NotPresent`.
    assert_eq!(get(&client, c, RecordType::A).await.unwrap(), None);
    assert_eq!(
        delete(&client, c, RecordType::A, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::NotPresent
    );
}

/// An update must fit one DNS message over TCP (65535 octets). A requested set that cannot fit
/// is refused before any request; a replacement that would not fit with the RRs read in its
/// prerequisite is refused after the read, before any update.
#[tokio::test]
async fn rfc2136_record_message_size() {
    let (mock, client) = setup().await;
    let value = |i: usize| format!("\"{i:04}{}\"", "v".repeat(250));
    let texts: Vec<String> = (0..300).map(value).collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let huge = rrset("s.example.org", RecordType::TXT, None, &refs);
    let err = set(&client, &huge, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.control().calls().is_empty());
    // 120 RRs of about 260 octets each fit once (about 37000 octets) but not twice.
    let first: Vec<&str> = refs[..120].to_vec();
    let second: Vec<&str> = refs[120..240].to_vec();
    let a = rrset("s.example.org", RecordType::TXT, None, &first);
    let b = rrset("s.example.org", RecordType::TXT, None, &second);
    assert_eq!(
        set(&client, &a, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    mock.control().clear_calls();
    let err = set(&client, &b, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!((queries(&mock), updates(&mock)), (1, 0));
    // The large set can still be deleted.
    assert_eq!(
        delete(&client, "s.example.org", RecordType::TXT, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
}

/// RDATA the record model cannot read is carried as non-canonical data in the generic form and
/// written back unchanged; a non-canonical value the server does not hold cannot be written.
#[tokio::test]
async fn rfc2136_record_non_canonical_data() {
    let (mock, client) = setup().await;
    let n = "nc.example.org";
    // Five octets are not an A record.
    mock.control().add_record(MockRecord {
        name: format!("{n}."),
        rtype: TYPE_A,
        ttl: 300,
        rdata: vec![192, 0, 2, 1, 7],
    });
    let read = get(&client, n, RecordType::A).await.unwrap().unwrap();
    assert_eq!(read.records().len(), 1);
    let raw = read.records()[0].clone();
    assert!(!raw.is_canonical());
    assert_eq!(raw.as_str(), "\\# 5 c000020107");
    // Kept as it is next to a new value: the prerequisite and the add carry the RDATA as read.
    let both = RrSet::new(
        dn(n),
        RecordType::A,
        None,
        [raw.clone(), rd(RecordType::A, "192.0.2.2")],
    )
    .unwrap();
    assert_eq!(
        set(&client, &both, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        stored(&mock, n, RecordType::A),
        [(vec![192, 0, 2, 1, 7], 300), (vec![192, 0, 2, 2], 300)]
    );
    // Introduced elsewhere: refused after the read, nothing written.
    mock.control().clear_calls();
    let elsewhere = RrSet::new(dn("nd.example.org"), RecordType::A, None, [raw]).unwrap();
    assert_eq!(
        set(&client, &elsewhere, Expect::Any)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidInput
    );
    assert_eq!(updates(&mock), 0);
}

/// A key that may update but not query: the record-level operations cannot observe the prior
/// state, and the record model has no outcome for a write it did not see; they are refused
/// with `Forbidden`, and nothing is written.
#[tokio::test]
async fn rfc2136_record_operations_need_read_access() {
    let (mock, client) = setup().await;
    mock.control().refuse_queries(true);
    let wanted = rrset("r.example.org", RecordType::A, None, &["192.0.2.1"]);
    let errors = [
        get(&client, "r.example.org", RecordType::A)
            .await
            .map(drop)
            .unwrap_err(),
        set(&client, &wanted, Expect::Absent)
            .await
            .map(drop)
            .unwrap_err(),
        delete(&client, "r.example.org", RecordType::A, Expect::Any)
            .await
            .map(drop)
            .unwrap_err(),
    ];
    for err in errors {
        assert_eq!(err.kind(), ErrorKind::Forbidden, "{err:?}");
    }
    assert_eq!(updates(&mock), 0);
}

/// A delegation: the NS set at the cut is read from the referral the server answers with, and
/// can be replaced and deleted; a name below the cut cannot be read (`Rejected`); a non-AA
/// answer without a referral is `ZoneNotFound`.
#[tokio::test]
async fn rfc2136_record_delegations() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(mock_record(
        "sub.example.org",
        RecordType::NS,
        3600,
        "ns1.sub.example.org.",
    ));
    let read = get(&client, "sub.example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        read,
        rrset(
            "sub.example.org",
            RecordType::NS,
            Some(3600),
            &["ns1.sub.example.org."]
        )
    );
    let wanted = rrset(
        "sub.example.org",
        RecordType::NS,
        None,
        &["ns1.sub.example.org.", "ns2.example.net."],
    );
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored(&mock, "sub.example.org", RecordType::NS).len(), 2);
    let err = get(&client, "www.sub.example.org", RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    let err = get(&client, "sub.example.org", RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    control.clear_calls();
    let err = set(
        &client,
        &rrset("www.sub.example.org", RecordType::A, None, &["192.0.2.1"]),
        Expect::Any,
    )
    .await
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(updates(&mock), 0);
    assert_eq!(
        delete(&client, "sub.example.org", RecordType::NS, Expect::Any)
            .await
            .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(stored(&mock, "sub.example.org", RecordType::NS).is_empty());
    control.push(Fault::on(Op::Query).clear_aa());
    let err = get(&client, "q.example.org", RecordType::A)
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
}

/// Two record operations on one name from two clients sharing a context are serialized: the
/// second reads after the first has written.
#[tokio::test]
async fn rfc2136_record_concurrent_sets_are_serialized() {
    let mock = Rfc2136Mock::start(Seed::standard()).await;
    let ctx = context();
    let one = client_with(&mock, KEY, STANDARD_SECRET, &ctx);
    let two = client_with(&mock, KEY, STANDARD_SECRET, &ctx);
    mock.control()
        .push(Fault::on_write().delay(Duration::from_millis(300)));
    let first = rrset("z.example.org", RecordType::A, None, &["192.0.2.1"]);
    let second = rrset("z.example.org", RecordType::A, None, &["192.0.2.2"]);
    let (a, b) = tokio::join!(set(&one, &first, Expect::Absent), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        set(&two, &second, Expect::Matches(&first)).await
    });
    assert_eq!(a.unwrap(), SetOutcome::Created);
    assert_eq!(b.unwrap(), SetOutcome::Replaced);
    let ops = ops_without_probes(&mock);
    assert_eq!(ops, [Op::Query, Op::Update, Op::Query, Op::Update]);
    assert_eq!(
        stored(&mock, "z.example.org", RecordType::A),
        [(vec![192, 0, 2, 2], DEFAULT_TTL)]
    );
}

/// Names outside the zone are refused before any request by every record operation.
#[tokio::test]
async fn rfc2136_record_name_outside_zone_sends_nothing() {
    let (mock, client) = setup().await;
    for name in ["a.example.net", "a.badexample.org"] {
        let wanted = rrset(name, RecordType::A, None, &["192.0.2.1"]);
        let errors = [
            client
                .get_rrset(&zone(), &dn(name), RecordType::A)
                .await
                .map(drop)
                .unwrap_err(),
            client
                .set_rrset(&zone(), &wanted, Expect::Any)
                .await
                .map(drop)
                .unwrap_err(),
            client
                .delete_rrset(&zone(), &dn(name), RecordType::A, Expect::Any)
                .await
                .map(drop)
                .unwrap_err(),
        ];
        for err in errors {
            assert_eq!(err.kind(), ErrorKind::NameOutsideZone, "{err:?}");
        }
    }
    // Also a set too large for any message: the zone check comes first.
    let texts: Vec<String> = (0..300)
        .map(|i| format!("\"{i:04}{}\"", "v".repeat(250)))
        .collect();
    let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
    let huge = rrset("a.example.net", RecordType::TXT, None, &refs);
    assert_eq!(
        client
            .set_rrset(&zone(), &huge, Expect::Any)
            .await
            .unwrap_err()
            .kind(),
        ErrorKind::NameOutsideZone
    );
    assert!(mock.control().calls().is_empty());
}

/// Only answer records owned by exactly the name, of exactly the type and class IN, are part of
/// the set read: a record of another name, another type or another class in the answer is not.
#[tokio::test]
async fn rfc2136_record_answers_for_other_names_are_ignored() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let n = "own.example.org";
    control.add_record(mock_record(n, RecordType::A, 300, "192.0.2.1"));
    for (owner, rtype, class) in [
        ("other.example.org.", TYPE_A, CLASS_IN),
        ("x.own.example.org.", TYPE_A, CLASS_IN),
        ("own.example.org.", TYPE_TXT, CLASS_IN),
        ("own.example.org.", TYPE_A, 3),
    ] {
        let rdata: &[u8] = if rtype == TYPE_A {
            &[192, 0, 2, 9]
        } else {
            b"\x01x"
        };
        control.push(Fault::on(Op::Query).extra_answer(owner, rtype, class, rdata));
        let read = get(&client, n, RecordType::A).await.unwrap().unwrap();
        assert_eq!(
            read,
            rrset(n, RecordType::A, Some(300), &["192.0.2.1"]),
            "{owner}"
        );
    }
    // A write after such a read names only the set's own RRs in its prerequisite.
    control.push(Fault::on(Op::Query).extra_answer(
        "other.example.org.",
        TYPE_A,
        CLASS_IN,
        &[192, 0, 2, 9],
    ));
    control.clear_calls();
    let wanted = rrset(n, RecordType::A, None, &["192.0.2.2"]);
    assert_eq!(
        set(&client, &wanted, Expect::Any).await.unwrap(),
        SetOutcome::Replaced
    );
    let calls = update_calls(&mock);
    let as_read: Vec<_> = calls[0]
        .prereqs
        .iter()
        .filter(|p| p.rtype != TYPE_CNAME)
        .collect();
    assert_eq!(as_read.len(), 1);
    assert_eq!(as_read[0].rdata, [192, 0, 2, 1]);
}

// ---- Wildcards (RFC 4592; design section 13.4, item 23) ----------------------------------------

/// The mock answers a query for a name that does not exist from the wildcard of its closest
/// encloser, as BIND, Knot DNS and PowerDNS do. A read that finds records asks the server, by an
/// UPDATE of the prerequisite "name is in use" alone, whether the name holds them: an add of
/// the wildcard's value below it stores it, its removal finds nothing, a record-level read finds
/// nothing and a write there creates the set (observed against the three servers on
/// 2026-12-08, `tests/rfc2136_servers.rs`, where the client reported `AlreadyPresent`,
/// `RrsetDeleted`, the wildcard's records and `PreconditionFailed`).
#[tokio::test]
async fn rfc2136_wildcard_answers_are_not_records_at_the_name() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(mock_record(
        "*.wild.example.org",
        RecordType::TXT,
        300,
        "\"synth\"",
    ));
    control.add_record(mock_record(
        "*.wild.example.org",
        RecordType::A,
        300,
        "192.0.2.99",
    ));
    let below = "_acme-challenge.a.wild.example.org";
    let below_dot = "_acme-challenge.a.wild.example.org.";

    // The query is answered from the wildcard, the probe says the name holds nothing.
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(below), &txt("synth"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    assert_eq!(control.txt(below_dot), ["synth"]);
    assert_eq!(probes(&mock), 1);
    // Now stored: the probe says so, and the add is idempotent.
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(below), &txt("synth"), None)
            .await
            .unwrap(),
        AddOutcome::AlreadyPresent
    );
    let other = "_acme-challenge.b.wild.example.org";
    assert_eq!(
        client
            .remove_txt_value(&zone(), &dn(other), &txt("synth"))
            .await
            .unwrap(),
        RemoveOutcome::NotPresent
    );
    control.clear_calls();
    assert_eq!(
        client
            .add_txt_value(&zone(), &dn(other), &txt("mine"), None)
            .await
            .unwrap(),
        AddOutcome::Created
    );
    // The new RRset has the configured TTL, not the wildcard's.
    assert_eq!(update_records(&mock)[0].2, DEFAULT_TTL);

    // The record level.
    let host = "c.wild.example.org";
    assert_eq!(get(&client, host, RecordType::A).await.unwrap(), None);
    let wanted = rrset(host, RecordType::A, Some(300), &["192.0.2.4"]);
    assert_eq!(
        set(&client, &wanted, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        get(&client, host, RecordType::A).await.unwrap(),
        Some(wanted)
    );
    // The wildcard itself, by its own name, is stored.
    let own = get(&client, "*.wild.example.org", RecordType::TXT)
        .await
        .unwrap();
    assert_eq!(
        own,
        Some(rrset(
            "*.wild.example.org",
            RecordType::TXT,
            Some(300),
            &["\"synth\""]
        ))
    );

    // A wildcard CNAME: a TXT value below it is created, not refused for a CNAME the name does
    // not hold, and a record-level read below it finds nothing.
    control.add_record(mock_record(
        "*.cn.example.org",
        RecordType::CNAME,
        300,
        "target.example.net.",
    ));
    let below_cname = "_acme-challenge.d.cn.example.org";
    assert_eq!(
        get(&client, below_cname, RecordType::TXT).await.unwrap(),
        None
    );
    let wanted = rrset(below_cname, RecordType::TXT, Some(300), &["\"v\""]);
    assert_eq!(
        set(&client, &wanted, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
}

/// The probe changes nothing and is a read: a server that refuses it (a key that may query but
/// not update), signed or not, or does not implement UPDATE leaves the answer as read; a signed
/// NOTAUTH is `ZoneNotFound`; SERVFAIL is repeated.
#[tokio::test]
async fn rfc2136_wildcard_probe_answers() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_txt(NAME_DOT, "stored", 60);
    control.push(Fault::on(Op::Update).rcode(REFUSED));
    assert_eq!(
        get(&client, NAME, RecordType::TXT).await.unwrap(),
        Some(rrset(NAME, RecordType::TXT, Some(60), &["\"stored\""]))
    );
    // An unsigned NOTAUTH or REFUSED (Knot DNS 3.4.6 answers NOTAUTH without a TSIG record to
    // a key that may query but not update, observed on 2026-12-08) and NOTIMP leave it as read.
    for fault in [
        Fault::on(Op::Update).rcode(NOTAUTH).unsigned(),
        Fault::on(Op::Update).rcode(REFUSED).unsigned(),
        Fault::on(Op::Update).rcode(4),
    ] {
        control.push(fault);
        assert_eq!(
            get(&client, NAME, RecordType::TXT).await.unwrap(),
            Some(rrset(NAME, RecordType::TXT, Some(60), &["\"stored\""]))
        );
    }
    control.push(Fault::on(Op::Update).rcode(NOTAUTH));
    let err = get(&client, NAME, RecordType::TXT).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
    control.clear_calls();
    control.push(Fault::on(Op::Update).rcode(SERVFAIL).times(2));
    assert_eq!(
        remove(&client, "stored").await.unwrap(),
        RemoveOutcome::RrsetDeleted
    );
    assert_eq!(probes(&mock), 3);
    // Nothing found: no probe.
    control.clear_calls();
    assert_eq!(get(&client, NAME, RecordType::TXT).await.unwrap(), None);
    assert_eq!(probes(&mock), 0);
}

// ---- Listing by zone transfer (RFC 5936; design sections 3.4 and 11.3) ------------------------

/// The apex SOA the listing tests seed: a zone transfer begins and ends with it.
fn soa_record() -> MockRecord {
    mock_record("example.org", RecordType::SOA, 3600, SOA_TEXT)
}

async fn list(client: &impl Provider) -> Result<ZoneListing, Error> {
    tokio::time::timeout(SLOW, client.list_rrsets(&zone()))
        .await
        .expect("the operation is bounded")
}

/// How many zone transfers the mock received.
fn transfers(mock: &Rfc2136Mock) -> usize {
    mock.control()
        .calls()
        .iter()
        .filter(|c| c.op == Op::Query && c.qtype == TYPE_AXFR)
        .count()
}

/// A zone with every type the record model has a canonical form for, a type without one, a
/// delegation, a wildcard, an IDN owner and a long TXT value, written through the client, is
/// listed with exactly those sets plus the SOA and the apex NS set, with their TTLs. Whether
/// the transfer comes in one message or in one message per record, every message signed or
/// only the first, every hundredth and the last: the same listing. Every listed set the
/// record-level operations can address is what `get_rrset` reads for it, and a `set_rrset` of it
/// is `Unchanged` without an update. A glue record below the delegation is listed, but a
/// record-level read or write of its name is `Rejected` (the server answers with a referral);
/// SOA and the apex NS set are read but not written.
#[tokio::test]
async fn rfc2136_listing_returns_every_set_as_get_reads_it() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(soa_record());
    control.add_record(mock_record(
        "example.org",
        RecordType::NS,
        3600,
        "ns1.example.org.",
    ));
    let long = format!("\"{}\"", "x".repeat(600));
    let idn = dn("пример.example.org").as_str().to_owned();
    let written = [
        ("example.org", RecordType::A, Some(300), vec!["192.0.2.80"]),
        (
            "example.org",
            RecordType::MX,
            Some(3600),
            vec!["10 mail.example.org.", "20 mx.example.net."],
        ),
        (
            "example.org",
            RecordType::TXT,
            None,
            vec!["\"v=spf1 mx -all\"", "\"quote \\\" and \\\\\""],
        ),
        (
            "example.org",
            RecordType::CAA,
            None,
            vec!["0 issue \"ca.example.net\""],
        ),
        (
            "example.org",
            RecordType::HTTPS,
            None,
            vec!["1 . alpn=\"h2\""],
        ),
        (
            "rt.example.org",
            RecordType::A,
            None,
            vec!["192.0.2.1", "192.0.2.2", "192.0.2.3"],
        ),
        (
            "rt.example.org",
            RecordType::AAAA,
            None,
            vec!["2001:db8::1"],
        ),
        (
            "_sip._tcp.example.org",
            RecordType::SRV,
            None,
            vec!["0 5 5060 sip.example.org.", "0 0 0 ."],
        ),
        (
            "alias.example.org",
            RecordType::CNAME,
            None,
            vec!["target.alias.example.org."],
        ),
        (
            "ptr.example.org",
            RecordType::PTR,
            None,
            vec!["host.ptr.example.org."],
        ),
        (
            "_443._tcp.example.org",
            RecordType::TLSA,
            None,
            vec!["3 1 1 0a1b2c3d4e5f"],
        ),
        (
            "ssh.example.org",
            RecordType::SSHFP,
            None,
            vec!["4 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"],
        ),
        (
            "svc.example.org",
            RecordType::SVCB,
            None,
            vec!["1 . alpn=\"h2,h3\" port=8443"],
        ),
        (
            "dname.example.org",
            RecordType::DNAME,
            None,
            vec!["other.example.net."],
        ),
        (
            "child.example.org",
            RecordType::NS,
            Some(172_800),
            vec!["ns1.child.example.org.", "ns2.example.net."],
        ),
        ("*.example.org", RecordType::A, None, vec!["192.0.2.10"]),
        (
            "unknown.example.org",
            RecordType::from_code(65_280),
            None,
            vec!["\\# 3 010203"],
        ),
        (
            idn.as_str(),
            RecordType::TXT,
            None,
            vec![long.as_str(), "\"second\""],
        ),
    ];
    let mut expected = vec![
        rrset("example.org", RecordType::SOA, Some(3600), &[SOA_TEXT]),
        rrset(
            "example.org",
            RecordType::NS,
            Some(3600),
            &["ns1.example.org."],
        ),
    ];
    for (name, rtype, ttl, texts) in &written {
        let wanted = rrset(name, *rtype, *ttl, texts);
        assert_eq!(
            set(&client, &wanted, Expect::Absent).await.unwrap(),
            SetOutcome::Created,
            "{name} {rtype}"
        );
        expected.push(wanted.with_ttl(Some(
            RrsetTtl::from_secs(ttl.unwrap_or(DEFAULT_TTL)).unwrap(),
        )));
    }
    // Glue below the delegation: written by another party, since the client refuses names at or
    // below a zone cut.
    control.add_record(mock_record(
        "ns1.child.example.org",
        RecordType::A,
        300,
        "192.0.2.53",
    ));
    let glue = rrset(
        "ns1.child.example.org",
        RecordType::A,
        Some(300),
        &["192.0.2.53"],
    );
    expected.push(glue.clone());
    // Each write advanced the serial by one, as BIND and Knot DNS do (the mock's
    // `served_update`); the glue was not written by an UPDATE.
    let serial: u32 = SOA_TEXT.split(' ').nth(2).unwrap().parse().unwrap();
    let moved = SOA_TEXT.replacen(
        &serial.to_string(),
        &(serial + u32::try_from(written.len()).unwrap()).to_string(),
        1,
    );
    expected[0] = rrset("example.org", RecordType::SOA, Some(3600), &[&moved]);
    let expected = ZoneListing::new(expected, Vec::new()).rrsets;
    let mut listing = None;
    for (per_message, sign_every) in [(0, 1), (1, 1), (1, 100), (3, 2), (2, 1000)] {
        control.transfer_records_per_message(per_message);
        control.transfer_sign_every(sign_every);
        let listed = list(&client).await.unwrap();
        assert!(listed.skipped.is_empty(), "{:?}", listed.skipped);
        assert_eq!(listed.rrsets, expected, "{per_message} {sign_every}");
        assert!(
            listed
                .rrsets
                .iter()
                .all(|set| set.records().iter().all(RecordData::is_canonical))
        );
        listing = Some(listed);
    }
    // The transfers were signed with the client's key.
    assert_eq!(transfers(&mock), 5);
    assert!(
        control
            .calls()
            .iter()
            .filter(|c| c.qtype == TYPE_AXFR)
            .all(|c| !c.request_mac.is_empty())
    );
    control.clear_calls();
    for listed in &listing.unwrap().rrsets {
        let name = listed.name().as_str();
        if *listed == glue {
            let err = get(&client, name, RecordType::A).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
            let err = set(&client, listed, Expect::Any).await.unwrap_err();
            assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
            continue;
        }
        let read = get(&client, name, listed.rtype()).await.unwrap();
        assert_eq!(read.as_ref(), Some(listed), "{name} {}", listed.rtype());
        if listed.rtype() == RecordType::SOA
            || (listed.rtype() == RecordType::NS && name == "example.org.")
        {
            continue;
        }
        assert_eq!(
            set(&client, listed, Expect::Any).await.unwrap(),
            SetOutcome::Unchanged,
            "{name} {}",
            listed.rtype()
        );
    }
    // Nothing was written.
    assert_eq!(updates(&mock), 0);
}

/// The records a DNSSEC signer keeps (DNSKEY at the apex, RRSIG and NSEC at a name), a meta type
/// the record model cannot hold, and two CNAME records at one name are reported in `skipped`
/// with `NotPlainRecords`; everything else is listed, and the listing does not fail.
#[tokio::test]
async fn rfc2136_listing_reports_skipped_sets() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(soa_record());
    control.add_record(mock_record(
        "www.example.org",
        RecordType::A,
        300,
        "192.0.2.1",
    ));
    let raw = |name: &str, rtype: u16, rdata: Vec<u8>| MockRecord {
        name: name.to_owned(),
        rtype,
        ttl: 300,
        rdata,
    };
    // Synthetic RDATA in the layouts of RFC 4034 sections 2.1, 3.1 and 4.1.
    let mut dnskey = vec![1, 1, 3, 13];
    dnskey.extend_from_slice(&[0x5a; 64]);
    let mut rrsig = vec![0, 1, 13, 3, 0, 0, 1, 44];
    rrsig.extend_from_slice(&[0x6a, 0, 0, 0, 0x69, 0, 0, 0, 0x12, 0x34]);
    rrsig.extend_from_slice(b"\x07example\x03org\x00");
    rrsig.extend_from_slice(&[0x7b; 64]);
    let mut nsec = b"\x03zzz\x07example\x03org\x00".to_vec();
    nsec.extend_from_slice(&[0, 6, 0x40, 0, 0, 0, 0, 3]);
    control.add_record(raw("example.org.", 48, dnskey));
    control.add_record(raw("www.example.org.", 46, rrsig));
    control.add_record(raw("www.example.org.", 47, nsec));
    control.add_record(raw("odd.example.org.", 128, vec![1, 2, 3]));
    control.add_record(mock_record(
        "two.example.org",
        RecordType::CNAME,
        300,
        "a.example.net.",
    ));
    control.add_record(mock_record(
        "two.example.org",
        RecordType::CNAME,
        300,
        "b.example.net.",
    ));
    let listing = list(&client).await.unwrap();
    let listed: Vec<(String, RecordType)> = listing
        .rrsets
        .iter()
        .map(|s| (s.name().to_string(), s.rtype()))
        .collect();
    assert_eq!(
        listed,
        [
            ("example.org.".to_owned(), RecordType::SOA),
            ("www.example.org.".to_owned(), RecordType::A),
        ]
    );
    let mut skipped: Vec<(String, String, SkipReason)> = listing
        .skipped
        .iter()
        .map(|s| (s.name.to_string(), s.type_name.clone(), s.reason))
        .collect();
    skipped.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
    let want = |name: &str, type_name: &str| {
        (
            name.to_owned(),
            type_name.to_owned(),
            SkipReason::NotPlainRecords,
        )
    };
    assert_eq!(
        skipped,
        [
            want("example.org.", "DNSKEY"),
            want("odd.example.org.", "NXNAME"),
            want("two.example.org.", "CNAME"),
            want("www.example.org.", "NSEC"),
            want("www.example.org.", "RRSIG"),
        ]
    );
}

/// RFC 5936 section 2.2: the client accepts any grouping, takes a duplicate RR once, expands a
/// name the server compressed inside the RDATA of an RFC 1035 type against another record of
/// the message, and keeps RDATA it cannot read as its type (a compression pointer inside a
/// DNAME, whose names RFC 3597 section 4 does not let a server compress) as non-canonical data
/// instead of misreading it.
#[tokio::test]
async fn rfc2136_listing_reads_what_a_server_may_send() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(soa_record());
    for _ in 0..2 {
        control.add_record(mock_record(
            "dup.example.org",
            RecordType::A,
            300,
            "192.0.2.7",
        ));
    }
    control.add_record(mock_record(
        "mx.example.org",
        RecordType::MX,
        300,
        "10 dup.example.org.",
    ));
    // The pointer refers to offset 12, the zone's name in the question of the first message.
    control.push(Fault::on(Op::Query).extra_answer(
        "dname.example.org.",
        39,
        CLASS_IN,
        &[3, b's', b'u', b'b', 0xc0, 12],
    ));
    let listing = list(&client).await.unwrap();
    let find = |name: &str, rtype: RecordType| {
        listing
            .rrsets
            .iter()
            .find(|s| s.name().as_str() == name && s.rtype() == rtype)
            .unwrap_or_else(|| panic!("{name} {rtype} in {listing:?}"))
    };
    assert_eq!(
        find("dup.example.org.", RecordType::A).records(),
        [rd(RecordType::A, "192.0.2.7")]
    );
    assert_eq!(
        find("mx.example.org.", RecordType::MX).records(),
        [rd(RecordType::MX, "10 dup.example.org.")]
    );
    let dname = find("dname.example.org.", RecordType::DNAME).records();
    assert_eq!(dname.len(), 1);
    assert!(!dname[0].is_canonical());
    assert_eq!(dname[0].as_str(), "\\# 6 03737562c00c");
}

/// The size limit of a zone transfer is the setting `max_transfer_mib`: a zone of about 1.3 MiB
/// on the wire is listed with the default (64) and with 2, and with 1 the listing fails with
/// `Protocol` naming the setting, after one transfer (the failure is not transient) and with
/// nothing returned. The bounds of the setting are 1 and 1024.
#[tokio::test]
async fn rfc2136_transfer_limit_is_a_setting() {
    let (mock, client) = setup().await;
    let control = mock.control();
    control.add_record(soa_record());
    // 28 TXT records of 49980 octets of data each (196 character-strings of 255 octets): about
    // 1.3 MiB of RDATA.
    const BULK: usize = 28;
    for i in 0..BULK {
        let mut rdata = Vec::new();
        for chunk in 0..196 {
            rdata.push(255);
            rdata.extend_from_slice(format!("{i:03}-{chunk:03}-").as_bytes());
            rdata.extend_from_slice(&[b'x'; 247]);
        }
        control.add_record(MockRecord {
            name: "bulk.example.org.".to_owned(),
            rtype: RecordType::TXT.code().unwrap(),
            ttl: 300,
            rdata,
        });
    }
    let with_limit = |mib: u32| {
        let mut config = settings(&mock, KEY);
        config.max_transfer_mib = mib;
        Rfc2136::new(config, credentials(STANDARD_SECRET), &context())
    };
    assert_eq!(settings(&mock, KEY).max_transfer_mib, 64);

    let listed = list(&client).await.unwrap();
    let bulk = listed
        .rrsets
        .iter()
        .find(|set| set.name() == &dn("bulk.example.org"))
        .unwrap();
    assert_eq!(bulk.records().len(), BULK);
    let two = with_limit(2).unwrap();
    assert_eq!(list(&two).await.unwrap().rrsets.len(), listed.rrsets.len());

    let one = with_limit(1).unwrap();
    let before = transfers(&mock);
    let err = list(&one).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    assert!(err.to_string().contains("max_transfer_mib"), "{err}");
    assert_eq!(transfers(&mock) - before, 1, "not repeated");
    // The other operations of the same client are not affected.
    assert_eq!(add(&one, "v1").await.unwrap(), AddOutcome::Created);

    for mib in [0, 1025, u32::MAX] {
        let err = with_limit(mib).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Config, "{mib}: {err:?}");
        assert!(err.to_string().contains("max_transfer_mib"), "{mib}: {err}");
    }
    assert!(with_limit(1024).is_ok());
}

/// Every way a transfer can fail ends the listing with an error and no records: a forged MAC in
/// a middle message, an unsigned last message, 100 unsigned messages in a row (99 are
/// accepted), a stream cut after the first message, a closing SOA with another serial, an
/// oversized length prefix, a record of another class, a refusal, a zone the server does not
/// serve, TSIG errors, SERVFAIL, and a zone without its SOA. Transient failures are repeated
/// up to three times, the others are not. No error text holds the secret or a MAC.
#[tokio::test]
async fn rfc2136_listing_failures() {
    let mock = Rfc2136Mock::start(canary_seed()).await;
    let control = mock.control();
    let ctx = context();
    let good = client_with(&mock, CANARY_KEY, CANARY_SECRET, &ctx);
    let badsig = client_with(&mock, KEY, CANARY_SECRET, &ctx);
    control.add_record(soa_record());
    for i in 0..110 {
        control.add_txt("bulk.example.org.", &format!("value-{i}"), 300);
    }
    let mut texts: Vec<(String, String)> = Vec::new();
    // Runs one listing that must fail with `kind` after `attempts` transfers.
    async fn failing(
        mock: &Rfc2136Mock,
        client: &Rfc2136,
        zone: &DomainName,
        kind: ErrorKind,
        attempts: usize,
        label: &str,
        texts: &mut Vec<(String, String)>,
    ) -> Error {
        let before = transfers(mock);
        let result = tokio::time::timeout(SLOW, client.list_rrsets(zone))
            .await
            .expect("the operation is bounded");
        let err = result.expect_err(label);
        assert_eq!(err.kind(), kind, "{label}: {err:?}");
        assert_eq!(transfers(mock) - before, attempts, "{label}: attempts");
        texts.push((label.to_owned(), format!("{err} {err:?}")));
        err
    }
    let z = zone();

    // One record per message from here on: the cut and the corrupted MAC below need a transfer
    // of many messages.
    // The boundary of RFC 8945 section 5.3.1: 99 unsigned messages in a row pass, 100 do not.
    control.transfer_records_per_message(1);
    control.transfer_sign_every(100);
    assert_eq!(list(&good).await.unwrap().rrsets.len(), 2);
    control.transfer_sign_every(101);
    let k = ErrorKind::Protocol;
    let err = failing(&mock, &good, &z, k, 1, "too many unsigned", &mut texts).await;
    assert!(err.to_string().contains("99 messages"), "{err}");
    control.transfer_sign_every(1);

    let once = [
        (
            "forged middle message",
            Fault::on(Op::Query).transfer_corrupt_mac(50),
            "does not verify",
        ),
        (
            "unsigned last message",
            Fault::on(Op::Query).transfer_unsigned_last(),
            "last message",
        ),
        (
            "record of another class",
            Fault::on(Op::Query).extra_answer("x.example.org.", TYPE_A, 3, &[192, 0, 2, 1]),
            "class IN",
        ),
    ];
    for (label, fault, needle) in once {
        control.push(fault);
        let err = failing(&mock, &good, &z, ErrorKind::Protocol, 1, label, &mut texts).await;
        assert!(err.to_string().contains(needle), "{label}: {err}");
    }
    // An unsigned last message is refused also when the server signs only some messages.
    control.transfer_sign_every(3);
    control.push(Fault::on(Op::Query).transfer_unsigned_last());
    let label = "unsigned last of a sparse transfer";
    failing(&mock, &good, &z, ErrorKind::Protocol, 1, label, &mut texts).await;
    control.transfer_sign_every(1);

    let repeated = [
        (
            "cut after the first message",
            Fault::on(Op::Query).transfer_cut_after(1).times(3),
        ),
        (
            "serial changed",
            Fault::on(Op::Query).transfer_serial_change().times(3),
        ),
        (
            "oversized length prefix",
            Fault::on(Op::Query).transfer_oversized_length().times(3),
        ),
        ("servfail", Fault::on(Op::Query).rcode(SERVFAIL).times(3)),
    ];
    for (label, fault) in repeated {
        control.push(fault);
        let err = failing(&mock, &good, &z, ErrorKind::Transient, 3, label, &mut texts).await;
        if label == "serial changed" {
            assert!(err.to_string().contains("changed during"), "{err}");
        }
    }
    // A transient failure that clears up: the second attempt lists the zone.
    control.push(Fault::on(Op::Query).transfer_serial_change());
    assert_eq!(list(&good).await.unwrap().rrsets.len(), 2);

    control.refuse_transfers(true);
    let k = ErrorKind::Forbidden;
    let refused = failing(&mock, &good, &z, k, 1, "refused", &mut texts).await;
    assert!(
        refused.to_string().contains("transfer"),
        "a hint about the transfer policy: {refused}"
    );
    control.refuse_transfers(false);
    let other = dn("example.net");
    let k = ErrorKind::ZoneNotFound;
    failing(&mock, &good, &other, k, 1, "not served", &mut texts).await;
    failing(&mock, &badsig, &z, ErrorKind::Auth, 1, "badsig", &mut texts).await;
    control.clock_skew(1000);
    failing(&mock, &good, &z, ErrorKind::Auth, 1, "badtime", &mut texts).await;
    control.clock_skew(0);
    control.push(Fault::on(Op::Query).rcode(NOTAUTH).tsig_error(BADSIG));
    failing(
        &mock,
        &good,
        &z,
        ErrorKind::Auth,
        1,
        "tsig error",
        &mut texts,
    )
    .await;
    control.push(Fault::on(Op::Query).rcode(FORMERR));
    let k = ErrorKind::Rejected;
    let formerr = failing(&mock, &good, &z, k, 1, "formerr", &mut texts).await;
    assert_eq!(formerr.provider_code().map(|c| c.as_str()), Some("FORMERR"));

    let mut secrets = secret_spellings(CANARY_SECRET);
    secrets.extend(mac_spellings(&control.calls()));
    control.reset();
    let k = ErrorKind::Transient;
    // The mock answers SERVFAIL for a zone it holds no SOA for (its own invention); the client's
    // check that a transfer begins with the SOA is tested in `axfr.rs`.
    let label = "mock without an soa answers servfail";
    failing(&mock, &good, &z, k, 3, label, &mut texts).await;
    secrets.extend(mac_spellings(&control.calls()));
    for (label, text) in &texts {
        assert_no_spelling(label, text, &secrets);
    }
    assert_eq!(texts.len(), 16);
}

// ---- Served over DNS ---------------------------------------------------------------------------

/// The mock's published state, linked to the DNS mock, is what the mock answers itself. The
/// mock answers only signed queries, so its own answers are read through the client.
#[cfg(feature = "inspector")]
mod served_over_dns {
    use std::net::{Ipv4Addr, SocketAddr};

    use zonewright::{Expect, Provider, RecordType, RrSet};
    use zonewright_mock::changes::ChangeSource as _;
    use zonewright_mock::dns::{DnsMock, Role};
    use zonewright_mock::link::{LinkOptions, link};
    use zonewright_mock::rfc2136::{Op, Rfc2136Mock, Seed};

    use super::common::dn;
    use super::common::link::{NAME, ZONE, ask, is_absent, rd, txt, txt_round_trip, values};
    use super::{KEY, NAME_DOT, setup};
    use zonewright_mock::rfc2136::STANDARD_SECRET;

    /// A TXT value goes to DNS and away again. An MX, a CNAME, a CAA and a TXT of two strings
    /// written through `set_rrset` are answered by the linked DNS mock exactly as the mock answers
    /// them itself.
    #[tokio::test]
    async fn rfc2136_txt_value_is_served_over_dns() {
        let (mock, client) = setup().await;
        let dns = DnsMock::start(Role::Authoritative).await;
        let link = txt_round_trip(&mock, &client, &dns).await;

        let records = [
            (ZONE, RecordType::MX, "10 mail.example.net."),
            (
                "alias.example.org",
                RecordType::CNAME,
                "target.example.net.",
            ),
            (ZONE, RecordType::CAA, "0 issue \"ca.example.net\""),
            (NAME, RecordType::TXT, "\"first\" \"second\""),
        ];
        for (name, rtype, text) in records {
            let rrset = RrSet::new(dn(name), rtype, None, [rd(rtype, text)]).unwrap();
            client
                .set_rrset(&dn(ZONE), &rrset, Expect::Any)
                .await
                .unwrap();
        }
        link.settled().await;
        for (name, rtype, text) in records {
            let linked = values(ask(dns.addr(), name, rtype).await);
            assert_eq!(linked, [rd(rtype, text)], "{name} {rtype}");
            let own = client.get_rrset(&dn(ZONE), &dn(name), rtype).await.unwrap();
            assert_eq!(own.unwrap().records(), linked.as_slice(), "{name} {rtype}");
        }
        assert_eq!(link.skipped(), 0);
    }

    /// A reset returns the mock to its seed: the record written through the client is gone from
    /// the mock, from its own answers and from the linked DNS mock, no request is recorded, and
    /// the client works again.
    #[tokio::test]
    async fn rfc2136_reset_returns_to_the_seed() {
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
        assert!(mock.control().calls().is_empty());
        link.settled().await;
        let answer = ask(dns.addr(), NAME, RecordType::TXT).await;
        assert!(is_absent(&answer), "{answer:?}");

        super::add(&client, "after-reset").await.unwrap();
        assert_eq!(mock.control().txt(NAME_DOT), ["after-reset"]);
        assert!(mock.control().count(Op::Update) > 0);
    }

    /// `start_on` binds to the address given; on a wildcard address the server answers on
    /// loopback.
    #[tokio::test]
    async fn rfc2136_mock_starts_on_a_given_address() {
        let mock = Rfc2136Mock::start_on(
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            Seed::standard(),
        )
        .await;
        assert!(mock.addr().ip().is_unspecified());
        let port = mock.addr().port();
        let mut config = super::settings(&mock, KEY);
        config.server = format!("127.0.0.1:{port}");
        let client = super::Rfc2136::new(
            config,
            super::credentials(STANDARD_SECRET),
            &super::context(),
        )
        .unwrap();
        super::add(&client, "on-loopback").await.unwrap();
        assert_eq!(mock.control().txt(NAME_DOT), ["on-loopback"]);
        let own = client
            .get_rrset(&dn(ZONE), &dn(NAME), RecordType::TXT)
            .await
            .unwrap();
        assert_eq!(own.unwrap().records(), [txt("on-loopback")]);
    }
}

// ---- Live (design section 12.5; run only by the maintainer) ------------------------------------
//
// This client speaks DNS over TCP, not HTTP. The request record of `common::live::log` holds its
// events (target `zonewright::rfc2136`): one entry per message exchange, with the operation
// (`check`, `query`, `transfer` or `update`, the one that changes the zone) as the method and the
// RCODE as the status; the message itself is never recorded.

/// The provider of the live tests.
const ID: ProviderId = ProviderId::Rfc2136;

/// The connection check and the record listing (a zone transfer); writes nothing
/// (`common::live::read_only`). The protocol has no zone listing, which the helper prints.
///
/// Requests: one signed UPDATE that holds only the prerequisite "the apex is in use" (the
/// check), and one AXFR, which the helper counts. Expected duration: a few seconds (an estimate: no run exists). Leaves nothing behind.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_rfc2136_read_only() {
    common::live::read_only(ID).await;
}

/// A zone the server does not serve, an AAAA and an NS set, the bounds of the TTL, 0 and
/// 2147483647 (`common::live::probes`). It asks no name server.
///
/// Requests: about 20 messages (an estimate), printed by the helper. Expected duration: a few
/// seconds (an estimate: no run exists). Everything it created is deleted by name and type.
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_rfc2136_probes() {
    common::live::probes(ID).await;
}

/// Two TXT values at one generated name `_zw-live-<16 hex digits>` in the zone
/// `ZONEWRIGHT_LIVE_RFC2136_ZONE`: `add_txt_value` gives `Created`, `Appended` and
/// `AlreadyPresent`, `remove_txt_value` gives `Removed`, `NotPresent` and `RrsetDeleted`. The key
/// must be allowed to query the zone: a server that refuses the queries makes the client take the
/// blind path (`Accepted`), which this test does not accept (NOT COVERED: the blind path, which
/// the mock tests cover).
///
/// Requests: one check, then a signed QUERY and, for a change, one signed UPDATE per operation:
/// about 12 messages (an estimate), counted at the end. Name servers: the TXT set exactly after the adds and exactly empty after
/// the removals (two waits of up to five minutes, the default; usually seconds). Expected
/// duration: under a minute (an estimate: no run exists). It removes exactly the values it added
/// afterwards, also when the body failed, and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_rfc2136_add_and_remove() {
    const TEST: &str = "add_and_remove";
    let (client, zone) = common::live::client(ID);
    let requests = common::live::log();
    let start = requests.mark();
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
                    || client.add_txt_value(&zone, &name, value, None),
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
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.add_txt_value(&zone, &name, b, None).await.unwrap(),
                AddOutcome::AlreadyPresent
            );
            // What the server accepted is what the zone's name servers serve.
            common::live::dns(
                ID,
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
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.remove_txt_value(&zone, &name, a).await.unwrap(),
                RemoveOutcome::NotPresent
            );
            assert_eq!(
                remove(1, RemoveOutcome::RrsetDeleted).await.unwrap(),
                RemoveOutcome::RrsetDeleted
            );
            common::live::dns(
                ID,
                &zone,
                &name,
                RecordType::TXT,
                common::live::Dns::Exact(Vec::new()),
            )
            .await;
        })
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);
    eprintln!(
        "live: {TEST}: {} requests in the body",
        requests.since(start).len()
    );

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

/// A record-level round trip of an A set at one generated name `zw-live-<16 hex digits>` in the
/// zone `ZONEWRIGHT_LIVE_RFC2136_ZONE`: create with `Expect::Absent` (two members, TTL 0, the
/// smallest the client accepts), read, find it in the listing (a zone transfer), replace it with
/// `Expect::Matches` (one member kept, one lost; no TTL, so the set keeps 0), repeat it
/// (`Unchanged`), change the TTL alone (to 30), delete it with `Expect::Matches`. Needs a key
/// that may query and transfer the zone.
///
/// Requests: per write a signed QUERY and one signed UPDATE whose prerequisites name the set as
/// read; the listing one AXFR: about 15 messages (an estimate), counted at the end; the unchanged
/// repeat must send no UPDATE. Name servers: the set
/// exactly after the create, after the replacement and the change of the TTL, and exactly empty
/// after the delete (three waits of up to five minutes, usually seconds). Expected duration:
/// under a minute (an estimate: no run exists). Afterwards it deletes the A set at that name,
/// which only this test wrote, also when the body failed, and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
#[allow(clippy::print_stderr)]
async fn live_rfc2136_record_round_trip() {
    const TEST: &str = "record_round_trip";
    let (client, zone) = common::live::client(ID);
    let requests = common::live::log();
    let start = requests.mark();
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
    let first = set(Some(PLAN_TTL), &["192.0.2.1", "192.0.2.2"]);
    let second = set(None, &["192.0.2.2", "192.0.2.3"]);
    let third = set(Some(PLAN_RAISED_TTL), &["192.0.2.2", "192.0.2.3"]);
    common::live::announce(TEST, &[&name]);

    let body = {
        let (client, zone, name) = (client.clone(), zone.clone(), name.clone());
        tokio::spawn(async move {
            // A write of unknown outcome is settled by a read (`common::live::settle`).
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
            let served = |records: &[RecordData]| {
                common::live::dns(
                    ID,
                    &zone,
                    &name,
                    RecordType::A,
                    common::live::Dns::Exact(records.to_vec()),
                )
            };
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
            let read = client.get_rrset(&zone, &name, RecordType::A).await.unwrap();
            assert_eq!(
                read,
                Some(second.clone().with_ttl(first.ttl())),
                "a replacement without a TTL keeps the set's"
            );
            let mark = common::live::log().mark();
            common::live::stop_if_rate_refused(TEST);
            assert_eq!(
                client.set_rrset(&zone, &second, Expect::Any).await.unwrap(),
                SetOutcome::Unchanged
            );
            let repeat = common::live::log().since(mark);
            assert!(
                !repeat.iter().any(common::live::Sent::is_rfc2136_write),
                "the unchanged repeat sent an UPDATE: {repeat:?}"
            );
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
    };
    let outcome = common::live::body_ended(TEST, &[&name], body.await);
    eprintln!(
        "live: {TEST}: {} requests in the body",
        requests.since(start).len()
    );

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
        common::live::dns(ID, &zone, &name, rtype, common::live::Dns::Exact(expected)).await;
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

/// The TTL a new rrset gets when the caller states none: the `ttl` of the settings the live
/// tests run with (60, the client's default, when they have none or `null`).
fn live_setting_ttl() -> RrsetTtl {
    let settings: serde_json::Value =
        serde_json::from_str(&common::live::env("ZONEWRIGHT_LIVE_RFC2136_SETTINGS")).unwrap();
    let secs = settings
        .get("ttl")
        .and_then(serde_json::Value::as_u64)
        .map_or(DEFAULT_TTL, |ttl| u32::try_from(ttl).unwrap());
    RrsetTtl::from_secs(secs).unwrap()
}

/// Where the requests of a run of the assumptions are recorded.
#[derive(Clone)]
enum Requests {
    /// A live run: the live request record, which holds this client's events (target
    /// `zonewright::rfc2136`: the operation and the RCODE of each exchange).
    Live(&'static common::live::RequestLog),
    /// The twin: the mock's own record of the messages it received.
    Mock(zonewright_mock::rfc2136::Control),
}

impl Requests {
    /// A position in the record, to read from later.
    fn mark(&self) -> usize {
        match self {
            Requests::Live(log) => log.mark(),
            Requests::Mock(control) => control.calls().len(),
        }
    }

    /// The number of messages sent since `mark`.
    fn count(&self, mark: usize) -> usize {
        match self {
            Requests::Live(log) => log.since(mark).len(),
            Requests::Mock(control) => control.calls().len().saturating_sub(mark),
        }
    }

    /// The messages since `mark`, as one line of the run's record.
    fn sent(&self, mark: usize) -> String {
        let sent: Vec<String> = match self {
            Requests::Live(log) => log
                .since(mark)
                .iter()
                .map(|sent| match sent.status {
                    Some(rcode) => format!("{} rcode {rcode}", sent.method),
                    None => format!("{} no answer", sent.method),
                })
                .collect(),
            Requests::Mock(control) => control
                .calls()
                .iter()
                .skip(mark)
                .map(|call| {
                    let op = match call.op {
                        Op::Update if call.updates.is_empty() => "UPDATE (prerequisites only)",
                        Op::Update => "UPDATE",
                        Op::Query if call.qtype == TYPE_AXFR => "AXFR",
                        Op::Query => "QUERY",
                    };
                    match call.rcode {
                        Some(rcode) => format!("{op} rcode {rcode}"),
                        None => format!("{op} no answer"),
                    }
                })
                .collect(),
        };
        format!("[{}]", sent.join(", "))
    }

    /// Whether a message since `mark` changed the zone (an UPDATE with an update section).
    fn wrote(&self, mark: usize) -> bool {
        match self {
            Requests::Live(log) => log
                .since(mark)
                .iter()
                .any(common::live::Sent::is_rfc2136_write),
            Requests::Mock(control) => control
                .calls()
                .iter()
                .skip(mark)
                .any(|call| call.op == Op::Update && !call.updates.is_empty()),
        }
    }
}

/// The TTL of every set of the assumptions but one: 0, the smallest the client accepts
/// (`TtlSupport::PerRrset { min: 0, .. }`), so that a changed or deleted set is not served from a
/// cache.
const PLAN_TTL: u32 = 0;
/// The TTL the changes of the TTL alone ask for.
const PLAN_RAISED_TTL: u32 = 30;
/// The types the listing reports as skipped (`src/providers/rfc2136/listing.rs`): DNSKEY, RRSIG,
/// NSEC, NSEC3 and NSEC3PARAM.
const SIGNER_TYPES: [u16; 5] = [48, 46, 47, 50, 51];

/// What a run of the assumptions writes, built once for the run and for its cleanup.
#[derive(Clone)]
struct Plan {
    zone: DomainName,
    base: DomainName,
    tag: String,
    /// The address of the name the targets inside the zone point at; written first.
    host: DomainName,
    txt_name: DomainName,
    /// The name of the value operations of item 8, and their values.
    value_name: DomainName,
    txt_values: Vec<Txt>,
    /// Every set of item 2, in the order of its creates.
    sets: Vec<RrSet>,
    /// Sets whose create is an observation: types a server may keep for itself (DNSKEY, CDS).
    observed: Vec<RrSet>,
    /// The address record below the delegation `delegation`: written before it.
    glue: DomainName,
    delegation: DomainName,
    /// The experiment of item 11, under a label of its own.
    experiment: [RrSet; 2],
    /// The name of the refusals of item 7, which must write nothing.
    refused_name: DomainName,
    /// A name outside the zone, for the refusals of item 7.
    outside: DomainName,
    race_name: DomainName,
    /// The set written without a TTL, and the TTL it must get (the `ttl` of the settings).
    ttl_setting: DomainName,
    setting_ttl: RrsetTtl,
}

impl Plan {
    #[allow(clippy::too_many_lines)]
    fn new(zone: &DomainName, prefix: &str, setting_ttl: RrsetTtl) -> Plan {
        let tag = format!("{:016x}", common::live::random_u64());
        let base = zone.prepend(&format!("{prefix}-{tag}")).unwrap();
        assert_ne!(&base, zone);
        // `prepend` takes one label, and some of the names below have two.
        let owner = |labels: &str| {
            labels
                .rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        let set = |name: DomainName, rtype: RecordType, texts: &[String]| {
            RrSet::new(
                name,
                rtype,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                texts.iter().map(|t| rd(rtype, t)),
            )
            .unwrap()
        };
        let texts = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        let hex = |from: u8, len: u8| {
            (0..len)
                .map(|i| format!("{:02x}", from.wrapping_add(i)))
                .collect::<String>()
        };
        let host = owner("host");
        let (h, z) = (host.to_string(), zone.to_string());
        let experiment_base = zone
            .prepend(&format!("{prefix}-{:016x}", common::live::random_u64()))
            .unwrap();
        assert_ne!(experiment_base, base);
        let experiment = [
            set(
                experiment_base.prepend("asked-first").unwrap(),
                RecordType::A,
                &texts(&["192.0.2.30"]),
            ),
            set(
                experiment_base.prepend("*").unwrap(),
                RecordType::A,
                &texts(&["192.0.2.31"]),
            ),
        ];
        // Every class of TXT value: the client writes any value as RDATA (`txt.rs`;
        // `Capabilities::txt_plain_only` is false).
        let txt_values = vec![
            txt(&format!("zw-live-{tag}-a")),
            txt(&format!("v=DKIM1; k=rsa; p={tag}")),
            txt(&format!("zw-live-{tag}-say-\"hi\"")),
            txt(&format!("\"zw-live-{tag}-in-quotes\"")),
            txt(&format!("zw-live-{tag}-back\\slash")),
            txt(&format!("zw-live-{tag}-café-юникод")),
            txt(&"z".repeat(255)),
            txt(&format!("zw-live-{tag}-{}", "y".repeat(300))),
            txt(&format!(" zw-live-{tag}-ends ")),
            txt(&format!("zw-live-{tag}\ttab")),
            txt(&format!("zw-live-{tag}-line\nfeed")),
            Txt::new(Vec::new()).unwrap(),
            Txt::new(vec![b'z', b'w', 0xff, 0xfe]).unwrap(),
        ];
        let txt_name = owner("txt");
        let glue = owner("ns.deleg");
        let delegation = owner("deleg");
        let sets: Vec<RrSet> = vec![
            set(
                host.clone(),
                RecordType::A,
                &texts(&["192.0.2.1", "192.0.2.2"]),
            ),
            set(owner("*"), RecordType::A, &texts(&["192.0.2.20"])),
            set(
                owner("v6"),
                RecordType::AAAA,
                &texts(&["2001:db8::10", "2001:db8::11"]),
            ),
            set(
                base.clone(),
                RecordType::CAA,
                &texts(&[
                    "0 issue \"ca.example.net\"",
                    "0 issuewild \"ca.example.net\"",
                ]),
            ),
            set(
                owner("caa-iodef"),
                RecordType::CAA,
                &texts(&["0 iodef \"mailto:security@example.net\""]),
            ),
            set(
                owner("caa-critical"),
                RecordType::CAA,
                &texts(&["128 issue \"ca.example.net\""]),
            ),
            set(
                owner("alias"),
                RecordType::CNAME,
                &texts(&["target.example.net."]),
            ),
            set(
                owner("alias-in"),
                RecordType::CNAME,
                std::slice::from_ref(&h),
            ),
            set(
                owner("alias-apex"),
                RecordType::CNAME,
                std::slice::from_ref(&z),
            ),
            set(
                owner("dname"),
                RecordType::DNAME,
                &texts(&["other.example.net."]),
            ),
            set(
                owner("dname-in"),
                RecordType::DNAME,
                std::slice::from_ref(&h),
            ),
            set(
                owner("dname-apex"),
                RecordType::DNAME,
                std::slice::from_ref(&z),
            ),
            set(
                owner("mx"),
                RecordType::MX,
                &[format!("10 {h}"), "20 mx.example.net.".to_owned()],
            ),
            set(owner("mx-apex"), RecordType::MX, &[format!("10 {z}")]),
            set(
                owner("sub"),
                RecordType::NS,
                &[h.clone(), "ns.zw-live.example.net.".to_owned()],
            ),
            set(owner("sub-apex"), RecordType::NS, std::slice::from_ref(&z)),
            set(
                owner("ptr"),
                RecordType::PTR,
                &[h.clone(), "target.example.net.".to_owned()],
            ),
            set(owner("ptr-apex"), RecordType::PTR, std::slice::from_ref(&z)),
            set(
                owner("_svc._tcp"),
                RecordType::SRV,
                &[
                    format!("10 20 5060 {h}"),
                    "20 0 5061 sip.example.net.".to_owned(),
                ],
            ),
            set(
                owner("_apex._tcp"),
                RecordType::SRV,
                &[format!("10 20 5060 {z}")],
            ),
            set(owner("_none._tcp"), RecordType::SRV, &texts(&["0 0 0 ."])),
            set(
                owner("https"),
                RecordType::HTTPS,
                &texts(&["1 . alpn=\"h2\"", "2 svc.example.net. alpn=\"h2,h3\""]),
            ),
            set(
                owner("https-in"),
                RecordType::HTTPS,
                &[format!("1 {h} alpn=\"h2\"")],
            ),
            set(owner("https-apex"), RecordType::HTTPS, &[format!("1 {z}")]),
            set(
                owner("svc"),
                RecordType::SVCB,
                &texts(&["1 svc.example.net. alpn=\"h2\"", "2 . port=8443"]),
            ),
            set(
                owner("svc-alias"),
                RecordType::SVCB,
                &texts(&["0 svc.example.net."]),
            ),
            set(
                owner("svc-in"),
                RecordType::SVCB,
                &[format!("1 {h} port=8443")],
            ),
            set(owner("svc-apex"), RecordType::SVCB, &[format!("1 {z}")]),
            set(
                owner("_443._tcp"),
                RecordType::TLSA,
                &texts(&["3 1 1 0a1b2c3d4e5f", "3 1 1 ffeeddccbbaa"]),
            ),
            set(
                owner("ssh"),
                RecordType::SSHFP,
                &[
                    format!("4 2 {}", hex(0x10, 32)),
                    format!("4 2 {}", hex(0x40, 32)),
                ],
            ),
            // A private type (RFC 6895 section 3.1), in the generic form of RFC 3597.
            set(
                owner("private"),
                RecordType::from_code(65_280),
                &texts(&["\\# 3 010203", "\\# 2 0405"]),
            ),
            RrSet::new(
                txt_name.clone(),
                RecordType::TXT,
                Some(RrsetTtl::from_secs(PLAN_TTL).unwrap()),
                txt_values.iter().map(|v| v.to_data().unwrap()),
            )
            .unwrap(),
            // Without a TTL: the `ttl` of the settings applies.
            RrSet::new(
                owner("ttl-setting"),
                RecordType::A,
                None,
                [rd(RecordType::A, "192.0.2.40")],
            )
            .unwrap(),
            // An address below a delegation, written before the delegation that hides it.
            set(glue.clone(), RecordType::A, &texts(&["192.0.2.50"])),
            set(delegation.clone(), RecordType::NS, &[glue.to_string()]),
        ];
        // A zone-signing key and a child's DS digest, both of no real key, in the generic form:
        // the listing skips the first and lists the second (`listing.rs`).
        let observed = vec![
            set(
                owner("dnskey"),
                RecordType::from_code(48),
                &[format!("\\# 68 0100030d{}", hex(1, 64))],
            ),
            set(
                owner("cds"),
                RecordType::from_code(59),
                &[format!("\\# 36 30390d02{}", hex(0x80, 32))],
            ),
        ];
        Plan {
            zone: zone.clone(),
            refused_name: owner("refused"),
            outside: dn(&format!("{prefix}-{tag}.invalid")),
            race_name: owner("race"),
            ttl_setting: owner("ttl-setting"),
            value_name: owner("txt-values"),
            base,
            tag,
            host,
            txt_name,
            txt_values,
            sets,
            observed,
            glue,
            delegation,
            experiment,
            setting_ttl,
        }
    }

    /// Every (name, type) the run may write: the cleanup list. The sets of item 2 in the reverse
    /// order of their creates, so that the delegation goes before the address below it, which
    /// cannot be addressed while the delegation exists.
    fn created(&self) -> Vec<(DomainName, RecordType)> {
        let mut created: Vec<(DomainName, RecordType)> = self
            .sets
            .iter()
            .rev()
            .chain(&self.observed)
            .map(|s| (s.name().clone(), s.rtype()))
            .collect();
        created.push((self.value_name.clone(), RecordType::TXT));
        created.push((self.race_name.clone(), RecordType::TXT));
        created.extend(
            self.experiment
                .iter()
                .map(|s| (s.name().clone(), s.rtype())),
        );
        created
    }

    /// The labels the run writes under.
    fn labels(&self) -> [DomainName; 2] {
        [
            self.base.clone(),
            self.experiment[0].name().parent().unwrap(),
        ]
    }
}

/// The two clients of a run, of different contexts (so with name locks of their own).
struct Clients {
    client: Arc<AnyProvider>,
    other: Arc<AnyProvider>,
}

/// Name-server questions that may fail in one run before the rest are not asked: each failed
/// one waits for the whole propagation timeout.
const DNS_FAILURES: usize = 2;

/// What a run of the assumptions found: the checks that did not hold, and the failed waits.
struct Findings {
    failed: Vec<String>,
    /// Whether the zone's name servers are asked (false in the twin).
    dns: bool,
    dns_failures: usize,
    zone: DomainName,
}

impl Findings {
    /// Records a check that did not hold, with a printed `FAILED` line; returns `ok`.
    #[allow(clippy::print_stderr)]
    fn note(&mut self, ok: bool, what: String) -> bool {
        if !ok {
            eprintln!("live: assumptions: FAILED: {what}");
            self.failed.push(what);
        }
        ok
    }

    /// Asks the zone's name servers for exactly `expected` at `name` and `rtype` (section 5 of
    /// `TESTING_PROVIDERS.md`): an NS set below the zone is a delegation, answered with a
    /// referral, and is not asked; after two failed waits nothing more is asked.
    #[allow(clippy::print_stderr)]
    async fn served(
        &mut self,
        name: &DomainName,
        rtype: RecordType,
        expected: Vec<RecordData>,
        what: &str,
    ) {
        if rtype == RecordType::NS && name != &self.zone {
            eprintln!(
                "live: assumptions: NOT APPLICABLE: {name} {rtype} {what} at the name servers: a \
                 delegation is answered with a referral"
            );
            return;
        }
        if !self.dns {
            eprintln!("live: dns: NOT ASKED for {name} {rtype} (run without the name servers)");
            return;
        }
        if self.dns_failures >= DNS_FAILURES {
            eprintln!("live: dns: NOT ASKED for {name} {rtype} {what} (two waits failed)");
            self.note(
                false,
                format!("{name} {rtype} {what} was not asked at the name servers"),
            );
            return;
        }
        let zone = self.zone.clone();
        if !live_served(&zone, name, rtype, expected).await {
            self.dns_failures += 1;
            self.note(
                false,
                format!("the name servers do not serve {name} {rtype} {what}"),
            );
        }
    }
}

/// The items of the assumptions (`TESTING_PROVIDERS.md`, section 6), run by
/// `live_rfc2136_assumptions` against the operator's server and by
/// `rfc2136_assumptions_steps_hold_against_the_mock` against the mock. Returns what did not hold.
/// `dns` asks the zone's name servers; without it every question is printed as not asked. The
/// documentation of the live test says what each item does.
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

    let Clients { client, other } = clients;
    let Plan {
        zone,
        base,
        tag,
        host,
        txt_name,
        value_name,
        txt_values,
        sets,
        observed,
        glue,
        delegation,
        experiment,
        refused_name,
        outside,
        race_name,
        ttl_setting,
        setting_ttl,
    } = plan;
    let mut f = Findings {
        failed: Vec::new(),
        dns,
        dns_failures: 0,
        zone: zone.clone(),
    };
    let start = requests.mark();
    let secs = |n: u32| Some(RrsetTtl::from_secs(n).unwrap());
    let find = |what: &str, rtype: RecordType| {
        let name = if what.is_empty() {
            base.clone()
        } else {
            what.rsplit('.')
                .fold(base.clone(), |name, label| name.prepend(label).unwrap())
        };
        sets.iter()
            .find(|s| s.name() == &name && s.rtype() == rtype)
            .unwrap()
            .clone()
    };

    // 1. The zone itself, read only.
    let report = client.check([&zone]).await;
    eprintln!("live: {TEST}: the check: {report:?}");
    f.note(
        matches!(&report, Ok(r) if r.credentials_verified
            && r.zones.first().is_some_and(|z| z.found)),
        format!("the check of the zone: {report:?}"),
    );
    let soa = client.get_rrset(&zone, &zone, RecordType::SOA).await;
    eprintln!("live: {TEST}: the zone's SOA reads as {soa:?}");
    f.note(
        matches!(&soa, Ok(Some(soa)) if soa.records().iter().all(RecordData::is_canonical)),
        format!("the zone's SOA does not read as one canonical record: {soa:?}"),
    );
    let apex_ns = client.get_rrset(&zone, &zone, RecordType::NS).await;
    eprintln!("live: {TEST}: the zone's NS rrset reads as {apex_ns:?}");
    if let Ok(Some(apex_ns)) = &apex_ns {
        f.note(
            apex_ns.records().iter().all(RecordData::is_canonical),
            "the zone's NS rrset holds non-canonical data".to_owned(),
        );
        // An observation (section 5, item 5): one round of questions.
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
        f.note(false, "the zone's NS rrset cannot be read".to_owned());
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
        if !f.note(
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
        f.note(
            equal,
            format!("{name} {rtype} does not read back as written: {read:?}"),
        );
        // A set written without a TTL takes the one of the settings.
        if let Ok(Some(read)) = &read {
            let asked = set.ttl().unwrap_or(setting_ttl);
            f.note(
                read.ttl() == Some(asked),
                format!(
                    "{name} {rtype} written with TTL {:?} reads {:?}, expected {asked:?}",
                    set.ttl(),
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
        f.note(
            matches!(repeat, Ok(SetOutcome::Unchanged)) && !requests.wrote(mark),
            format!("a repeat of {name} {rtype} is not unchanged without a write: {repeat:?}"),
        );
    }
    let delegated = written
        .iter()
        .any(|w| w.name() == &delegation && w.rtype() == RecordType::NS);
    // Types a server may keep for itself: what the server does is observed, and only what the
    // client does with a set the server took is checked.
    let mut observed_written: Vec<RrSet> = Vec::new();
    for set in &observed {
        let (name, rtype) = (set.name(), set.rtype());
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
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!(
            "live: {TEST}: observation: create {name} {rtype}: {outcome:?}; it reads {read:?}"
        );
        if matches!(outcome, Ok(SetOutcome::Created))
            && matches!(&read, Ok(Some(read)) if read.same_records(set))
        {
            observed_written.push(set.clone());
        } else {
            eprintln!(
                "live: {TEST}: observation: the server did not keep {name} {rtype} as written; \
                 its listing rule is not checked"
            );
        }
    }

    // 3. The listing of the zone (a zone transfer).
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
            let (hidden, shown): (Vec<&RrSet>, Vec<&RrSet>) =
                written.iter().chain(&observed_written).partition(|set| {
                    set.rtype()
                        .code()
                        .is_some_and(|code| SIGNER_TYPES.contains(&code))
                });
            for set in &shown {
                f.note(
                    below.iter().any(|listed| {
                        listed.name() == set.name()
                            && listed.rtype() == set.rtype()
                            && listed.same_records(set)
                            && (set.ttl().is_none() || listed.ttl() == set.ttl())
                    }),
                    format!(
                        "{} {} is not in the listing as written",
                        set.name(),
                        set.rtype()
                    ),
                );
            }
            f.note(
                below.len() == shown.len(),
                format!(
                    "the listing holds {} rrsets under the label, {} were written to be listed",
                    below.len(),
                    shown.len()
                ),
            );
            for set in &hidden {
                let (name, rtype) = (set.name(), set.rtype());
                f.note(
                    listing.skipped.iter().any(|s| {
                        &s.name == name
                            && s.type_name == rtype.to_string()
                            && s.reason == SkipReason::NotPlainRecords
                    }),
                    format!("{name} {rtype} is not reported as skipped (NotPlainRecords)"),
                );
            }
        }
        Err(e) => {
            f.note(false, format!("the listing failed: {e:?}"));
        }
    }
    // The address below the delegation is listed (checked above), but the record-level
    // operations cannot address it: the server answers its name with a referral.
    if delegated && written.iter().any(|w| w.name() == &glue) {
        let read = client.get_rrset(&zone, &glue, RecordType::A).await;
        eprintln!("live: {TEST}: {glue} A below the delegation reads {read:?}");
        f.note(
            matches!(&read, Err(e) if e.kind() == ErrorKind::Rejected),
            format!("a read of {glue} A below the delegation is not Rejected: {read:?}"),
        );
        let moved = RrSet::new(
            glue.clone(),
            RecordType::A,
            secs(TTL),
            [rd(RecordType::A, "192.0.2.51")],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &moved, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a write of {glue} A below the delegation: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected) && !requests.wrote(mark),
            format!("a write of {glue} A below the delegation is not Rejected: {outcome:?}"),
        );
    }

    // 4. The name servers.
    for set in written.iter().chain(&observed_written) {
        let (name, rtype) = (set.name(), set.rtype());
        if delegated && name == &glue {
            eprintln!(
                "live: {TEST}: NOT APPLICABLE: {name} {rtype} at the name servers: it is below a \
                 delegation, answered with a referral"
            );
            continue;
        }
        f.served(name, rtype, set.records().to_vec(), "as written")
            .await;
    }

    // 5. Replacements without a TTL, which keep the set's, each read back and asked at the
    // name servers. The sets as they are now are in `written`, and a replacement that held
    // takes the place of its set.
    let moved = |what: &str, rtype: RecordType, texts: &[String]| {
        RrSet::new(
            find(what, rtype).name().clone(),
            rtype,
            None,
            texts.iter().map(|t| rd(rtype, t)),
        )
        .unwrap()
    };
    for after in [
        // One member kept, one replaced.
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
        moved(
            "",
            RecordType::CAA,
            &[
                "0 issue \"ca.example.net\"".to_owned(),
                "0 issuewild \"ca2.example.net\"".to_owned(),
            ],
        ),
        // Target changes.
        moved("alias", RecordType::CNAME, &[host.to_string()]),
        moved(
            "dname",
            RecordType::DNAME,
            &["other2.example.net.".to_owned()],
        ),
        moved(
            "ptr",
            RecordType::PTR,
            &[host.to_string(), "target2.example.net.".to_owned()],
        ),
        // One exchange changes only its priority.
        moved(
            "mx",
            RecordType::MX,
            &[format!("30 {host}"), "20 mx.example.net.".to_owned()],
        ),
        // A delegation: one name server kept, one replaced (read through the client only).
        moved(
            "sub",
            RecordType::NS,
            &[host.to_string(), "ns2.zw-live.example.net.".to_owned()],
        ),
        // One target changes only its port.
        moved(
            "_svc._tcp",
            RecordType::SRV,
            &[
                format!("10 20 5062 {host}"),
                "20 0 5061 sip.example.net.".to_owned(),
            ],
        ),
        // One value changes, the others stay.
        RrSet::new(
            txt_name.clone(),
            RecordType::TXT,
            None,
            [txt(&format!("zw-live-{tag}-b"))]
                .iter()
                .chain(txt_values.iter().skip(1))
                .map(|v| v.to_data().unwrap()),
        )
        .unwrap(),
    ] {
        let (name, rtype) = (after.name(), after.rtype());
        let Some(position) = written
            .iter()
            .position(|w| w.name() == name && w.rtype() == rtype)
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
        let read = client.get_rrset(&zone, name, rtype).await;
        eprintln!("live: {TEST}: after the replacement {name} {rtype} reads {read:?}");
        let ok = matches!(outcome, Ok(SetOutcome::Replaced))
            && matches!(&read, Ok(Some(read)) if read.same_records(&after));
        f.note(
            ok,
            format!("the replacement of {name} {rtype} did not hold"),
        );
        if let Ok(Some(read)) = &read {
            f.note(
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
        if let Some(slot) = written.get_mut(position) {
            *slot = after.clone();
        }
        f.served(name, rtype, after.records().to_vec(), "as replaced")
            .await;
    }

    // 6. A change of the TTL alone, on the first set of every type written (the address below
    // the delegation excepted: it cannot be addressed).
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a change from the provider's default TTL to a number and \
         back: the client offers no provider default (every record carries a TTL on the wire)"
    );
    let mut attempted: Vec<RecordType> = Vec::new();
    let mut retuned_types: Vec<RecordType> = Vec::new();
    let mut retuned_sets: Vec<RrSet> = Vec::new();
    for position in 0..written.len() {
        let Some(current) = written.get(position).cloned() else {
            continue;
        };
        let (name, rtype) = (current.name().clone(), current.rtype());
        if name == glue || attempted.contains(&rtype) {
            continue;
        }
        attempted.push(rtype);
        let retuned = current.clone().with_ttl(secs(RAISED_TTL));
        let mark = requests.mark();
        let outcome = common::live::settle(
            TEST,
            "change of the TTL",
            &client,
            &zone,
            &name,
            rtype,
            |read: Option<&RrSet>| read == Some(&retuned),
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
        f.note(
            ok,
            format!("a TTL change of {name} {rtype} did not leave the set with the new TTL"),
        );
        if ok {
            retuned_types.push(rtype);
            if let Some(slot) = written.get_mut(position) {
                *slot = retuned.clone();
            }
            retuned_sets.push(retuned);
        }
    }
    for rtype in &attempted {
        f.note(
            retuned_types.contains(rtype),
            format!("no TTL change of a set of type {rtype} held"),
        );
    }
    for set in &retuned_sets {
        f.served(
            set.name(),
            set.rtype(),
            set.records().to_vec(),
            "after the change of its TTL",
        )
        .await;
    }

    // 7. What the client refuses before any request: a name outside the zone, the provider's
    // default TTL, a TXT value too long for one message, SOA (read only), a pseudo-type without
    // a type code, a query type.
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TTL below or above the bounds: the client accepts 0 to \
         2147483647, every value a TTL can hold (RFC 2181 section 8)"
    );
    eprintln!(
        "live: {TEST}: NOT APPLICABLE: a TXT class the client refuses: it writes every value as \
         RDATA (txt_plain_only is false); only the size of one message bounds it"
    );
    {
        let long = Txt::new(vec![b'x'; 65_000]).unwrap();
        let refusals: Vec<(&str, RrSet, &[ErrorKind])> = vec![
            (
                "a name outside the zone",
                RrSet::new(
                    outside.clone(),
                    RecordType::A,
                    secs(TTL),
                    [rd(RecordType::A, "192.0.2.60")],
                )
                .unwrap(),
                &[ErrorKind::NameOutsideZone],
            ),
            (
                "the provider's default TTL",
                RrSet::new(
                    refused_name.clone(),
                    RecordType::A,
                    Some(RrsetTtl::ProviderDefault),
                    [rd(RecordType::A, "192.0.2.60")],
                )
                .unwrap(),
                &[ErrorKind::InvalidInput],
            ),
            (
                "a TXT set too long for one DNS message",
                RrSet::new(
                    refused_name.clone(),
                    RecordType::TXT,
                    secs(TTL),
                    [long.to_data().unwrap()],
                )
                .unwrap(),
                &[ErrorKind::InvalidInput],
            ),
            (
                "an SOA set",
                RrSet::new(
                    refused_name.clone(),
                    RecordType::SOA,
                    secs(TTL),
                    [rd(RecordType::SOA, SOA_TEXT)],
                )
                .unwrap(),
                &[ErrorKind::UnsupportedRecordType],
            ),
            (
                "an ALIAS set (no type code)",
                RrSet::new(
                    refused_name.clone(),
                    RecordType::ALIAS,
                    secs(TTL),
                    [rd(RecordType::ALIAS, "target.example.net.")],
                )
                .unwrap(),
                &[ErrorKind::UnsupportedRecordType],
            ),
            (
                "a query type (IXFR)",
                RrSet::new(
                    refused_name.clone(),
                    RecordType::from_code(251),
                    secs(TTL),
                    [rd(RecordType::from_code(251), "\\# 1 00")],
                )
                .unwrap(),
                &[ErrorKind::InvalidInput],
            ),
        ];
        for (what, set, kinds) in &refusals {
            let (name, rtype) = (set.name(), set.rtype());
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.set_rrset(&zone, set, Expect::Any).await;
            eprintln!(
                "live: {TEST}: {what} through set_rrset: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            f.note(
                matches!(&outcome, Err(e) if kinds.contains(&e.kind())) && !requests.wrote(mark),
                format!("{what} was not refused before a write: {outcome:?}"),
            );
            // A read confirms that nothing was written where the name and type can be read.
            if name.is_within(&zone) && [RecordType::A, RecordType::TXT].contains(&rtype) {
                let read = client.get_rrset(&zone, name, rtype).await;
                f.note(
                    matches!(read, Ok(None)),
                    format!("after the refusal of {what}, {name} {rtype} reads {read:?}"),
                );
            }
        }
        let value_refusals: [(&str, &DomainName, Txt, Option<RrsetTtl>, ErrorKind); 3] = [
            (
                "a name outside the zone",
                &outside,
                txt(&format!("zw-live-{tag}-outside")),
                None,
                ErrorKind::NameOutsideZone,
            ),
            (
                "a value too long for one DNS message",
                &refused_name,
                long.clone(),
                None,
                ErrorKind::InvalidInput,
            ),
            (
                "the provider's default TTL",
                &refused_name,
                txt(&format!("zw-live-{tag}-refused")),
                Some(RrsetTtl::ProviderDefault),
                ErrorKind::InvalidInput,
            ),
        ];
        for (what, name, value, ttl, kind) in &value_refusals {
            let mark = requests.mark();
            common::live::stop_if_rate_refused(TEST);
            let outcome = client.add_txt_value(&zone, name, value, *ttl).await;
            eprintln!(
                "live: {TEST}: {what} through add_txt_value: {:?}, sent {}",
                outcome.as_ref().map_err(Error::kind),
                requests.sent(mark)
            );
            f.note(
                matches!(&outcome, Err(e) if e.kind() == *kind) && requests.count(mark) == 0,
                format!("{what} was not refused by add_txt_value before any request: {outcome:?}"),
            );
        }
        let read = client
            .get_rrset(&zone, &refused_name, RecordType::TXT)
            .await;
        f.note(
            matches!(read, Ok(None)),
            format!("after the refusals {refused_name} TXT reads {read:?}"),
        );
    }
    // What the server refuses by the prerequisites the client sends, reported as `Rejected`
    // (`records.rs`, `txt.rs`): a CNAME next to other data (YXDOMAIN), an A set and a TXT value
    // next to a CNAME (refused after the read without an UPDATE, and by the prerequisite "no
    // CNAME RRset" with YXRRSET). The sets at those names stay as they were.
    let cname_rules = [("host", RecordType::A), ("alias", RecordType::CNAME)]
        .map(|(what, rtype)| find(what, rtype).name().clone());
    let [beside_data, beside_cname] = &cname_rules;
    if let (Some(data_now), Some(cname_now)) = (
        written
            .iter()
            .find(|w| w.name() == beside_data && w.rtype() == RecordType::A)
            .cloned(),
        written
            .iter()
            .find(|w| w.name() == beside_cname && w.rtype() == RecordType::CNAME)
            .cloned(),
    ) {
        let cname = RrSet::new(
            beside_data.clone(),
            RecordType::CNAME,
            secs(TTL),
            [rd(RecordType::CNAME, "target.example.net.")],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &cname, Expect::Any).await;
        eprintln!(
            "live: {TEST}: a CNAME at {beside_data}, which holds an A set: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected),
            format!("a CNAME next to other data is not Rejected: {outcome:?}"),
        );
        let address = RrSet::new(
            beside_cname.clone(),
            RecordType::A,
            secs(TTL),
            [rd(RecordType::A, "192.0.2.61")],
        )
        .unwrap();
        let mark = requests.mark();
        common::live::stop_if_rate_refused(TEST);
        let outcome = client.set_rrset(&zone, &address, Expect::Any).await;
        eprintln!(
            "live: {TEST}: an A set at {beside_cname}, which holds a CNAME: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected) && !requests.wrote(mark),
            format!("an A set next to a CNAME is not Rejected before a write: {outcome:?}"),
        );
        let mark = requests.mark();
        let value = txt(&format!("zw-live-{tag}-beside-cname"));
        common::live::stop_if_rate_refused(TEST);
        let outcome = client
            .add_txt_value(&zone, beside_cname, &value, secs(TTL))
            .await;
        eprintln!(
            "live: {TEST}: a TXT value at {beside_cname}, which holds a CNAME: {:?}, sent {}",
            outcome.as_ref().map_err(Error::kind),
            requests.sent(mark)
        );
        f.note(
            matches!(&outcome, Err(e) if e.kind() == ErrorKind::Rejected),
            format!("a TXT value next to a CNAME is not Rejected: {outcome:?}"),
        );
        for (name, rtype, now) in [
            (beside_data, RecordType::A, Some(&data_now)),
            (beside_data, RecordType::CNAME, None),
            (beside_cname, RecordType::CNAME, Some(&cname_now)),
            (beside_cname, RecordType::A, None),
            (beside_cname, RecordType::TXT, None),
        ] {
            let read = client.get_rrset(&zone, name, rtype).await;
            let held = match (&read, now) {
                (Ok(Some(read)), Some(now)) => read.same_records(now),
                (Ok(None), None) => true,
                _ => false,
            };
            f.note(
                held,
                format!("after the refusals next to a CNAME, {name} {rtype} reads {read:?}"),
            );
        }
    }

    // 8. TXT value operations. A value joins the set the record level wrote, as item 5 left
    // it, and leaves it; the others stay, with the set's TTL.
    if let Some(txt_set) = written
        .iter()
        .find(|w| w.name() == &txt_name && w.rtype() == RecordType::TXT)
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
        f.note(
            matches!(added, Ok(AddOutcome::Appended)),
            format!("a value added to the TXT set: {added:?}"),
        );
        let mut with: Vec<RecordData> = txt_set.records().to_vec();
        with.push(joined.to_data().unwrap());
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: with the value {txt_name} TXT reads {read:?}");
        f.note(
            matches!(&read, Ok(Some(read)) if read.records().len() == with.len()
                && with.iter().all(|r| read.contains(r))
                && read.ttl() == txt_set.ttl()),
            "the TXT set does not hold its values and the added one, with its TTL".to_owned(),
        );
        if added.is_ok() {
            f.served(&txt_name, RecordType::TXT, with, "with the added value")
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
        f.note(
            matches!(removed, Ok(RemoveOutcome::Removed)),
            format!("the value removed from the TXT set: {removed:?}"),
        );
        let read = client.get_rrset(&zone, &txt_name, RecordType::TXT).await;
        f.note(
            matches!(&read, Ok(Some(read)) if read.same_records(&txt_set)),
            format!("after the removal the TXT set reads {read:?}"),
        );
        if removed.is_ok() {
            f.served(
                &txt_name,
                RecordType::TXT,
                txt_set.records().to_vec(),
                "after the removal of the added value",
            )
            .await;
        }
    }
    // Every value class through the value operations, at a name of their own: added one by
    // one, read back, served, removed one by one.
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
                || client.add_txt_value(&zone, &value_name, value, secs(TTL)),
            )
            .await;
            eprintln!("live: {TEST}: add value {index} at {value_name}: {added:?}");
            added_all &= f.note(
                matches!(&added, Ok(outcome) if *outcome == expected),
                format!("add value {index} at {value_name}: {added:?}"),
            );
        }
        let data: Vec<RecordData> = txt_values.iter().map(|v| v.to_data().unwrap()).collect();
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        eprintln!("live: {TEST}: the values at {value_name} read {read:?}");
        f.note(
            matches!(&read, Ok(Some(read)) if read.records().len() == data.len()
                && data.iter().all(|d| read.contains(d))
                && read.ttl() == secs(TTL)),
            format!("the values at {value_name} do not read back as added"),
        );
        if added_all {
            f.served(
                &value_name,
                RecordType::TXT,
                data,
                "as added value by value",
            )
            .await;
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
            f.note(
                !added_all || matches!(&removed, Ok(outcome) if *outcome == expected),
                format!("remove value {index} at {value_name}: {removed:?}"),
            );
        }
        let read = client.get_rrset(&zone, &value_name, RecordType::TXT).await;
        f.note(
            matches!(read, Ok(None)),
            format!("after the removals {value_name} TXT reads {read:?}"),
        );
        if added_all {
            f.served(
                &value_name,
                RecordType::TXT,
                Vec::new(),
                "after the removals",
            )
            .await;
        }
    }
    // One value added by two clients that share no lock: each reads, finds no value and adds
    // it; the server ignores a duplicate add (RFC 2136 section 3.4.2.2), so the name holds the
    // value once.
    let race_value = txt(&format!("zw-live-{tag}-race"));
    let mark = requests.mark();
    let (a, b) = tokio::join!(
        common::live::settle_value(
            TEST,
            "add",
            &client,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || client.add_txt_value(&zone, &race_name, &race_value, secs(TTL)),
        ),
        common::live::settle_value(
            TEST,
            "add",
            &other,
            &zone,
            &race_name,
            &race_value,
            true,
            AddOutcome::Created,
            || other.add_txt_value(&zone, &race_name, &race_value, secs(TTL)),
        ),
    );
    eprintln!(
        "live: {TEST}: one value added at {race_name} TXT by two clients at once: {a:?} and \
         {b:?}, sent {}",
        requests.sent(mark)
    );
    let fine = |o: &Result<AddOutcome, Error>| {
        matches!(o, Ok(AddOutcome::Created | AddOutcome::AlreadyPresent))
    };
    let raced = fine(&a) && fine(&b);
    f.note(
        raced,
        format!("one value added by two clients at once: {a:?} and {b:?}"),
    );
    let race_data = vec![race_value.to_data().unwrap()];
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    eprintln!(
        "live: {TEST}: after the two adds {race_name} TXT reads {read:?} ({} copies)",
        read.as_ref()
            .ok()
            .and_then(Option::as_ref)
            .map_or(0, |set| set.records().len())
    );
    f.note(
        matches!(&read, Ok(Some(read)) if read.records() == race_data.as_slice()),
        format!("the value added by two clients is not held once: {read:?}"),
    );
    if raced {
        f.served(
            &race_name,
            RecordType::TXT,
            race_data,
            "added twice at once",
        )
        .await;
    }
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
    f.note(
        !raced || matches!(removed, Ok(RemoveOutcome::RrsetDeleted)),
        format!("the value added by two clients was not removed: {removed:?}"),
    );
    let read = client.get_rrset(&zone, &race_name, RecordType::TXT).await;
    f.note(
        matches!(read, Ok(None)),
        format!("after the removal {race_name} TXT reads {read:?}"),
    );
    if raced {
        f.served(&race_name, RecordType::TXT, Vec::new(), "after the removal")
            .await;
    }

    // 9. Deletes, in the reverse order of the creates (the delegation before the address below
    // it), and a read at once after each.
    let mut deleted: Vec<RrSet> = Vec::new();
    for set in written.iter().rev().chain(&observed_written) {
        let (name, rtype) = (set.name(), set.rtype());
        let mark = requests.mark();
        let done = if rtype == RecordType::TXT && name == &txt_name {
            // Two clients that do not share a lock: both read the set, both send a delete whose
            // prerequisite names it; the slower one finds it gone (NXRRSET, `Conflict`), reads
            // again and reports `NotPresent`.
            let (a, b) = tokio::join!(
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &client,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || client.delete_rrset(&zone, name, rtype, Expect::Any),
                ),
                common::live::settle_delete(
                    TEST,
                    "delete",
                    &other,
                    &zone,
                    name,
                    rtype,
                    DeleteOutcome::Deleted,
                    || other.delete_rrset(&zone, name, rtype, Expect::Any),
                ),
            );
            eprintln!(
                "live: {TEST}: two deletes of {name} {rtype} at once: {a:?} and {b:?}, sent {}",
                requests.sent(mark)
            );
            let done = |o: &Result<DeleteOutcome, Error>| {
                matches!(o, Ok(DeleteOutcome::Deleted | DeleteOutcome::NotPresent))
            };
            f.note(
                done(&a)
                    && done(&b)
                    && (matches!(a, Ok(DeleteOutcome::Deleted))
                        || matches!(b, Ok(DeleteOutcome::Deleted))),
                format!("two deletes of {name} {rtype} at once: {a:?} and {b:?}"),
            )
        } else {
            // Whatever TTL the items above left: an expectation without one.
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
            f.note(
                matches!(outcome, Ok(DeleteOutcome::Deleted)),
                format!("delete {name} {rtype}: {outcome:?}"),
            )
        };
        let read = client.get_rrset(&zone, name, rtype).await;
        f.note(
            matches!(read, Ok(None)),
            format!("a read at once after the delete of {name} {rtype}: {read:?}"),
        );
        if done {
            deleted.push(set.clone());
        }
    }
    eprintln!("live: {TEST}: a read at once after each delete found nothing, unless noted above");

    // 11. The experiment, created before the wait for the absences and observed during it, so
    // that it adds no wait of its own: only what the server answers can fail the test here.
    let [asked_first, _] = &experiment;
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
    let mut experiment_written = Vec::new();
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
        if f.note(
            matches!(outcome, Ok(SetOutcome::Created)),
            format!("experiment: create {} A: {outcome:?}", set.name()),
        ) {
            experiment_written.push(set.clone());
        }
    }
    let wait = ID
        .meta()
        .default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    let watch = async {
        for set in &experiment_written {
            let what = if set.name() == asked_first.name() {
                "asked for before it existed"
            } else {
                "never asked for, next to the name that was"
            };
            eprintln!("live: {TEST}: experiment: {} A, {what}", set.name());
            observe(
                dns,
                &zone,
                set.name(),
                RecordType::A,
                set.records().to_vec(),
                wait,
            )
            .await;
        }
    };
    // 9, continued: one wait for the absence of every set whose delete succeeded. The set
    // written without a TTL is asked for last: the TTL of the settings can be longer than the
    // others', and the name servers may keep it for that long.
    let absences = async {
        let (slow, quick): (Vec<&RrSet>, Vec<&RrSet>) =
            deleted.iter().partition(|set| set.name() == &ttl_setting);
        for set in quick.into_iter().chain(slow) {
            f.served(set.name(), set.rtype(), Vec::new(), "after its delete")
                .await;
        }
    };
    tokio::join!(watch, absences);
    for set in &experiment_written {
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
        f.note(
            matches!(outcome, Ok(DeleteOutcome::Deleted)),
            format!("experiment: delete {} A: {outcome:?}", set.name()),
        );
    }

    // 10. The unobserved assumptions of the client's sources.
    eprintln!(
        "live: {TEST}: item 10: no comment of src/providers/rfc2136/ states an unobserved \
         assumption (the hits name the record model's missing outcome for an unseen prior state \
         and the TSIG verdict for an error answer without a MAC); what the client takes from \
         the server's behavior is checked by items 2, 3, 7, 8 and 9"
    );
    eprintln!("live: {TEST}: {} requests in all", requests.count(start));
    f.failed
}

/// Exercises every assumption of the client (`TESTING_PROVIDERS.md`, section 6) against the
/// operator's name server, in the zone `ZONEWRIGHT_LIVE_RFC2136_ZONE` under one generated label
/// `<ZONEWRIGHT_LIVE_RFC2136_PREFIX>-<16 hex digits>`; it writes nothing at the zone itself.
/// Every item prints what it met (`live: assumptions: ...`), an item that does not hold is
/// recorded as `FAILED` and the run goes on, and the test fails at its end with the list. Its
/// items are [`assumptions_steps`], which `rfc2136_assumptions_steps_hold_against_the_mock` runs
/// against the mock. A write whose outcome is unknown is settled by a read
/// (`common::live::settle`).
///
/// The operator needs a name server that accepts signed updates (TSIG) for a zone delegated to
/// it, lets the key query the zone (the record level needs it) and transfer it (the listing is an
/// AXFR), and the key. Every set that changes is written with TTL 0, the smallest the client
/// accepts; one set is written without a TTL and must read back with the `ttl` of the settings
/// (60 when they have none).
///
/// 1. The zone itself, read only: `check`; the SOA and the NS rrset as the client reads them;
///    the NS rrset at the name servers as an observation (one round of questions).
/// 2. Writes (`Expect::Absent`, read back equal and canonical with the TTL asked for, and
///    `Unchanged` when set again; the twin also checks that the repeat sent no UPDATE). The
///    client writes every type with a type code (`TypeSet::AnyWithCode`), so the test writes a
///    representative set and every type the client documents specially:
///    - A, AAAA, CAA, CNAME, DNAME, MX, NS, PTR, SRV, HTTPS, SVCB, TLSA, SSHFP, TXT, and a
///      private type (65280, in the generic form of RFC 3597), which the listing must show as a
///      plain set;
///    - names: the label itself (CAA), names below it, a wildcard, `_svc._tcp` below it;
///    - two members in the sets of A, AAAA, CAA, MX, NS, PTR, SRV, HTTPS, SVCB, TLSA, SSHFP, the
///      private type and TXT;
///    - CNAME, DNAME, MX, NS, PTR, SRV, HTTPS and SVCB targets outside the zone, inside it
///      (`host`, written first with an address) and the zone itself; an SRV "no service"
///      (`0 0 0 .`), an SVCB in alias mode, HTTPS and SVCB with the target `.`. A server that
///      checks MX and SRV targets inside the zone for an address record may refuse the targets
///      equal to the zone where the apex has none: the operator's zone needs an address at the
///      apex;
///    - CAA with the tags `issue`, `issuewild` and `iodef`, the flags 0 and 128;
///    - TXT: every class, since the client writes any value as RDATA: plain, spaces and `;`, a
///      double quote inside, wrapped in double quotes, a backslash, text outside ASCII, exactly
///      255 octets, more than 255 (two strings), spaces at both ends, a tab, a line feed, the
///      empty value, octets that are not UTF-8;
///    - a delegation (`deleg`) with an address below it (`ns.deleg`), written before it;
///    - as observations, since a server may keep these types for itself or refuse them at a
///      name below the apex: a DNSKEY and a CDS set (no real key). Where the server took them,
///      the listing must report the DNSKEY set as skipped (`NotPlainRecords`) and list the CDS
///      set, as the client documents; they are asked at the name servers and deleted like the
///      others.
/// 3. `list_rrsets` (one AXFR) holds every set under the same name and type with the same
///    records (the TTL compared where it was written as a number), and nothing else under the
///    label; DNSKEY is reported as skipped instead. The address below the delegation is listed,
///    and a read and a write of it are `Rejected` (the server answers with a referral), as the
///    client documents.
/// 4. Every authoritative name server serves exactly each set (`common::live::dns`), the
///    wildcard asked by its own name. NOT APPLICABLE: the NS sets below the zone and the address
///    below the delegation, which a name server answers with a referral.
/// 5. Replacements without a TTL, which keep the set's 0: A and AAAA sets that keep one member
///    and lose one, a CAA value, CNAME, DNAME and PTR targets, an MX priority alone, an NS set
///    that keeps one name server (read through the client only), an SRV port alone, one TXT
///    value. Each is read back and, but the NS set, asked at the name servers.
/// 6. A change of the TTL alone, to 30, on the first set of every type written: it reads back
///    with the new TTL and the same records, and is asked at the name servers. NOT APPLICABLE:
///    from the provider's default to a number and back (the client offers no provider default).
/// 7. Refusals before any request (`InvalidInput`, `UnsupportedRecordType` or, for the name,
///    `NameOutsideZone`): a name outside the zone (through `set_rrset` and `add_txt_value`), the
///    provider's default TTL (both), a TXT value too long for one DNS message (both), an SOA set
///    (read only), an ALIAS set (no type code), a query type. Passed when the error is of those
///    kinds and the request record shows no UPDATE that changes the zone; a read showing nothing
///    at the name confirms it where the name and type can be read. NOT
///    APPLICABLE: a TTL outside the bounds (0 to 2147483647, every value a TTL can hold) and a
///    refused TXT class (every value is written as RDATA). Then the refusals that rest on the
///    server's evaluation of the prerequisites the client sends, each `Rejected` with the sets
///    as they were: a CNAME at a name that holds an A set (YXDOMAIN to "name is not in use"),
///    an A set at a name that holds a CNAME (seen by the read; no UPDATE in the twin), a TXT
///    value at that name (YXRRSET to "no CNAME RRset").
/// 8. TXT value operations: a value joins the TXT set the record level wrote and leaves it, the
///    others staying with the set's TTL (asked at the name servers each time); every value class
///    of item 2 added one by one at a name of their own, read back, served, removed one by one
///    and no longer served; two clients of different contexts adding one value at once (each
///    `Created` or `AlreadyPresent`; the server ignores a duplicate add), after which the name
///    holds the value once, asked at the name servers, then removed.
/// 9. Deletes in the reverse order of the creates: the TXT set by two clients of different
///    contexts at once (the slower meets its failed prerequisite and reports `NotPresent`),
///    every other set by one client with `Expect::Matches`; a read at once afterwards finds
///    nothing; then one wait for the absence of every set whose delete succeeded.
/// 10. The unobserved assumptions: the grep of section 2.1, item 4 finds only a statement of
///     design (records.rs and client.rs: the record model has no outcome for a write whose prior
///     state was not seen, so a refused query is `Forbidden`) and the TSIG verdict
///     `UnverifiedError` (tsig.rs, transport.rs), which names an answer without a MAC, not an
///     assumption: nothing to check. What the client takes from the server's behavior is checked
///     by items 2, 3, 7, 8 and 9.
/// 11. The experiment, an observation, under a second generated label: an A set at
///     `asked-first` is asked for before it exists; it and a wildcard next to it are created and
///     observed at the name servers for up to five minutes during the wait of item 9, with each
///     server's time printed; both are deleted and their removal is not waited for.
///
/// Not covered: the number of requests and "no write request" (the live request record holds
/// the events of the HTTP transport only; proposed: let `common::live`'s record also take the
/// events of target `zonewright::rfc2136`, with `op` as the method and `rcode` as the status);
/// the blind path of a key that may update but not query (the operator's key may query; the mock
/// tests cover it); a refused or oversized zone transfer and its bounds (`max_transfer_mib`, the
/// time limits: the zone of a test is small, and the key may transfer); a prerequisite that fails
/// because another writer changed the set between the read and the write, beyond what the two
/// deletes of item 9 meet (`rfc2136_record_concurrent_change_is_conflict` covers it against the
/// mock); RRSIG and NSEC beside a CNAME and writes of RRSIG, NSEC, NSEC3, NSEC3PARAM, CDNSKEY and
/// ZONEMD (a server keeps them for a signed zone; DNSKEY and CDS stand for the two listing rules);
/// the SOA and the apex NS set at the apex (a test never writes at the apex;
/// `rfc2136_record_soa_and_apex_ns_are_not_writable` covers them); an UPDATE that exceeds one
/// message only once the RRs read are in its prerequisite (`rfc2136_record_message_size`); the
/// TSIG errors (`rfc2136_tsig_errors_are_auth_errors`).
///
/// About 400 messages and about 110 questions to the name servers, each usually answered within
/// seconds when the server notifies its secondaries, and waited for at most five minutes (no
/// propagation timeout is stated); the experiment can add up to ten minutes, overlapping the
/// last wait. Expected duration 2 to 10 minutes (an estimate: no run exists). Everything it
/// created is deleted afterwards by name and type, also when an item failed; it touches nothing
/// else and leaves nothing behind.
///
/// After a rate refusal nothing more is sent, the cleanup included, and the test's names are
/// printed for removal by hand (`TESTING_PROVIDERS.md`, section 4, rule 5).
#[tokio::test]
#[ignore = "live API: run only by the maintainer"]
async fn live_rfc2136_assumptions() {
    const TEST: &str = "assumptions";
    let (client, zone) = common::live::client(ID);
    // A second client with a context, and so with name locks, of its own.
    let (other, _) = common::live::client(ID);
    let prefix = common::live::env("ZONEWRIGHT_LIVE_RFC2136_PREFIX");
    let plan = Plan::new(&zone, &prefix, live_setting_ttl());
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
        Requests::Live(common::live::log()),
        true,
    ));
    let outcome = common::live::body_ended(
        TEST,
        &created.iter().map(|(name, _)| name).collect::<Vec<_>>(),
        body.await,
    );

    // Cleanup: every name and type the test wrote at, all below its own random labels.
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

/// The twin of `live_rfc2136_assumptions` (`TESTING_PROVIDERS.md`, section 2.1, item 2): the
/// same items against the mock, without the name servers, on a zone with an SOA and an NS set at
/// its apex, and with the mock's own record of the messages it received as the request log. Every
/// item holds, and after the cleanup no record is left under the labels.
#[tokio::test]
async fn rfc2136_assumptions_steps_hold_against_the_mock() {
    let mut seed = Seed::standard();
    seed.records.push(soa_record());
    for ns in ["ns1.example.net.", "ns2.example.net."] {
        seed.records
            .push(mock_record("example.org", RecordType::NS, 3600, ns));
    }
    let mock = Rfc2136Mock::start(seed).await;
    // Each client on a context of its own, so with name locks of its own.
    let build = || {
        Arc::new(
            AnyProvider::from_json(
                ID,
                &serde_json::json!({ "server": mock.server(), "key_name": KEY }).to_string(),
                &SecretString::from(
                    serde_json::json!({ "secret": b64(STANDARD_SECRET) }).to_string(),
                ),
                &context(),
            )
            .unwrap(),
        )
    };
    let client = build();
    let plan = Plan::new(&zone(), "zwlive", RrsetTtl::from_secs(DEFAULT_TTL).unwrap());
    let failed = assumptions_steps(
        plan.clone(),
        Clients {
            client: client.clone(),
            other: build(),
        },
        Requests::Mock(mock.control().clone()),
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
    let left: Vec<MockRecord> = mock
        .control()
        .all_records()
        .into_iter()
        .filter(|r| labels.iter().any(|label| dn(&r.name).is_within(label)))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// ---- Kept TXT, SOA, the apex NS set and DS (design sections 2.6, 3.6 and 3.7; decision 146) ----

/// The character-strings `parts`.
fn strings(parts: &[&[u8]]) -> CharacterStrings {
    CharacterStrings::new(parts.iter().map(|part| part.to_vec())).unwrap()
}

/// TXT RDATA of `parts`, each with its length octet (RFC 1035 section 3.3.14).
fn txt_wire(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.push(u8::try_from(part.len()).unwrap());
        out.extend_from_slice(part);
    }
    out
}

fn kept_set(name: &str, ttl: Option<u32>, records: Vec<CharacterStrings>) -> RrSet {
    RrSet::new_txt_kept(
        dn(name),
        ttl.map(|t| RrsetTtl::from_secs(t).unwrap()),
        records,
    )
    .unwrap()
}

async fn get_kept(client: &impl Provider, name: &str) -> Option<RrSet> {
    tokio::time::timeout(
        SLOW,
        client.get_rrset_with(&zone(), &dn(name), RecordType::TXT, TxtBoundaries::Kept),
    )
    .await
    .expect("the operation is bounded")
    .unwrap()
}

/// The TXT RDATA the mock holds at `name`, sorted.
fn stored_txt(mock: &Rfc2136Mock, name: &str) -> Vec<Vec<u8>> {
    stored(mock, name, RecordType::TXT)
        .into_iter()
        .map(|(rdata, _)| rdata)
        .collect()
}

/// A kept TXT set is written string by string, read back as the server holds it, `Unchanged`
/// when repeated, listed in the kept reading, and a change of the cuts alone is a replacement;
/// the joined reading of the same records joins them.
#[tokio::test]
async fn rfc2136_kept_txt_round_trip() {
    let (mock, client) = setup().await;
    // A zone transfer begins with the zone's SOA.
    seed_apex(&mock, 1);
    let (hundred, two_hundred) = (vec![b'y'; 100], vec![b'z'; 200]);
    let wanted = kept_set(
        "kept.example.org",
        Some(300),
        vec![
            strings(&[b"a", b"b"]),
            strings(&[&hundred, &two_hundred]),
            strings(&[b"", b"x"]),
        ],
    );
    assert_eq!(wanted.txt_boundaries(), TxtBoundaries::Kept);
    assert_eq!(
        set(&client, &wanted, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    let mut expected = vec![
        txt_wire(&[b"a", b"b"]),
        txt_wire(&[&hundred, &two_hundred]),
        txt_wire(&[b"", b"x"]),
    ];
    expected.sort();
    assert_eq!(stored_txt(&mock, "kept.example.org"), expected);

    let read = get_kept(&client, "kept.example.org").await.unwrap();
    assert_eq!(read.txt_boundaries(), TxtBoundaries::Kept);
    assert!(read.same_records(&wanted), "{read:?}");
    assert_eq!(read.ttl(), wanted.ttl());
    // The same set again: nothing is sent.
    mock.control().clear_calls();
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Unchanged
    );
    assert_eq!(updates(&mock), 0);

    // The joined reading joins each record's strings.
    let joined = get(&client, "kept.example.org", RecordType::TXT)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(joined.txt_boundaries(), TxtBoundaries::Joined);
    let mut values: Vec<Vec<u8>> = joined
        .records()
        .iter()
        .map(|data| Txt::from_data(data).unwrap().as_bytes().to_vec())
        .collect();
    values.sort();
    let mut long = hundred.clone();
    long.extend_from_slice(&two_hundred);
    let mut want = vec![b"ab".to_vec(), long, b"x".to_vec()];
    want.sort();
    assert_eq!(values, want);

    // The listing in the kept reading holds the set as `get_rrset_with` reads it.
    let listing = client
        .list_rrsets_with(&zone(), TxtBoundaries::Kept)
        .await
        .unwrap();
    let listed = listing
        .rrsets
        .iter()
        .find(|set| set.name() == &dn("kept.example.org"))
        .unwrap();
    assert_eq!(listed, &read);

    // The cuts of one record change, nothing else: a replacement under the set as read.
    let recut = kept_set(
        "kept.example.org",
        Some(300),
        vec![
            strings(&[b"ab"]),
            strings(&[&hundred, &two_hundred]),
            strings(&[b"", b"x"]),
        ],
    );
    mock.control().clear_calls();
    assert_eq!(
        set(&client, &recut, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Replaced
    );
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].prereqs.len(), 4, "the three RRs read and no CNAME");
    let mut expected = vec![
        txt_wire(&[b"ab"]),
        txt_wire(&[&hundred, &two_hundred]),
        txt_wire(&[b"", b"x"]),
    ];
    expected.sort();
    assert_eq!(stored_txt(&mock, "kept.example.org"), expected);
    // A kept expectation of a joined write, and the other way round, is refused before any
    // request.
    mock.control().clear_calls();
    let joined_set = rrset("kept.example.org", RecordType::TXT, None, &["\"ab\""]);
    let err = set(&client, &joined_set, Expect::Matches(&recut))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.control().calls().is_empty());
}

/// RFC 2136 carries the RDATA itself (RFC 1035 section 3.3.14), so no form a writer may give is
/// unseen at the server (design section 2.6: "whatever a server is seen to alter" is refused,
/// and the local-server runs of `tests/rfc2136_servers.rs` look for such a form). Every form a
/// `CharacterStrings` can hold is written as given: empty strings alone and between others,
/// strings of exactly 255 octets, many strings. The one refusal is a set that cannot fit one
/// message, before any request.
#[tokio::test]
async fn rfc2136_kept_txt_refuses_unseen_forms() {
    let (mock, client) = setup().await;
    let full = vec![b'f'; 255];
    let forms: Vec<Vec<&[u8]>> = vec![
        vec![b""],
        vec![b"", b"", b""],
        vec![b"a", b"", b"b"],
        vec![&full],
        vec![&full, &full, b"c"],
        vec![b"a "; 40],
        vec![b"\x00\x7f\xff", b"\"\\"],
    ];
    for (i, form) in forms.iter().enumerate() {
        let name = format!("form-{i}.example.org");
        let wanted = kept_set(&name, None, vec![strings(form)]);
        assert_eq!(
            set(&client, &wanted, Expect::Absent).await.unwrap(),
            SetOutcome::Created,
            "{form:?}"
        );
        assert_eq!(stored_txt(&mock, &name), vec![txt_wire(form)], "{form:?}");
        let read = get_kept(&client, &name).await.unwrap();
        assert!(read.same_records(&wanted), "{form:?}: {read:?}");
    }
    // Two records of 250 strings of 255 octets each do not fit the 65535 octets of one UPDATE.
    mock.control().clear_calls();
    let big: Vec<&[u8]> = vec![&full; 250];
    let mut other = big.clone();
    other[0] = b"other";
    let too_big = kept_set(
        "big.example.org",
        None,
        vec![strings(&big), strings(&other)],
    );
    let err = set(&client, &too_big, Expect::Absent).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.control().calls().is_empty());
}

/// Records another writer stored with other cuts: the kept reading reads their strings, the
/// joined one their joined values; a joined write keeps them octet for octet; RDATA that is not
/// a list of character-strings is non-canonical data in both readings; the value layer removes a
/// record whose joined value is the value, whatever its cuts.
#[tokio::test]
async fn rfc2136_kept_read_of_foreign_forms() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let (hundred, two_hundred) = (vec![b'p'; 100], vec![b'q'; 200]);
    let foreign = [
        txt_wire(&[b"a", b"", b"b"]),
        txt_wire(&[&hundred, &two_hundred]),
        // A length octet that runs past the RDATA.
        b"\x05ab".to_vec(),
    ];
    for rdata in &foreign {
        control.add_record(MockRecord {
            name: NAME_DOT.to_owned(),
            rtype: TYPE_TXT,
            ttl: 120,
            rdata: rdata.clone(),
        });
    }
    let kept = get_kept(&client, NAME).await.unwrap();
    let texts: Vec<&str> = kept.records().iter().map(RecordData::as_str).collect();
    let long = format!("\"{}\" \"{}\"", "p".repeat(100), "q".repeat(200));
    for text in ["\"a\" \"\" \"b\"", long.as_str(), "\\# 3 056162"] {
        assert!(texts.contains(&text), "{text} in {texts:?}");
    }
    let malformed = kept
        .records()
        .iter()
        .find(|data| data.as_str().starts_with("\\#"))
        .unwrap();
    assert!(!malformed.is_canonical());

    let joined = get(&client, NAME, RecordType::TXT).await.unwrap().unwrap();
    let texts: Vec<&str> = joined.records().iter().map(RecordData::as_str).collect();
    assert!(texts.contains(&"\"ab\""), "{texts:?}");
    assert!(texts.contains(&"\\# 3 056162"), "{texts:?}");

    // A joined write that adds a value keeps the foreign records as they are stored.
    let mut wider: Vec<RecordData> = joined.records().to_vec();
    wider.push(rd(RecordType::TXT, "\"mine\""));
    let wider = RrSet::new(name(), RecordType::TXT, None, wider).unwrap();
    assert_eq!(
        set(&client, &wider, Expect::Matches(&joined))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let held = stored_txt(&mock, NAME);
    for rdata in &foreign {
        assert!(held.contains(rdata), "{rdata:?} kept");
    }
    assert!(held.contains(&txt_wire(&[b"mine"])));

    // The value layer removes the record whose joined value is "ab", cut as it is.
    assert_eq!(remove(&client, "ab").await.unwrap(), RemoveOutcome::Removed);
    assert!(!stored_txt(&mock, NAME).contains(&foreign[0]));
}

/// Writes in the default joined reading never change the strings of a record they keep (design
/// section 2.7; the defect class of the review's M1 at nic.ru): another writer's records
/// `"txtvers=1" "rp=printers/1"` and 255 + 45 octets stay octet for octet through a TTL-only
/// `set_rrset` of the joined set as read (sent with their RDATA as read), through `add_txt_value`
/// of another value and through `remove_txt_value` of it.
#[tokio::test]
async fn rfc2136_joined_writes_keep_foreign_cuts() {
    let (mock, client) = setup().await;
    let control = mock.control();
    let (s255, s45) = (vec![b'f'; 255], vec![b'g'; 45]);
    let foreign = [
        txt_wire(&[b"txtvers=1", b"rp=printers/1"]),
        txt_wire(&[&s255, &s45]),
    ];
    for rdata in &foreign {
        control.add_record(MockRecord {
            name: NAME_DOT.to_owned(),
            rtype: TYPE_TXT,
            ttl: 120,
            rdata: rdata.clone(),
        });
    }
    let holds_foreign = |mock: &Rfc2136Mock| {
        let held = stored_txt(mock, NAME);
        foreign.iter().all(|rdata| held.contains(rdata))
    };
    let joined = get(&client, NAME, RecordType::TXT).await.unwrap().unwrap();
    let longer = joined.clone().with_ttl(Some(secs(600)));
    assert_eq!(
        set(&client, &longer, Expect::Matches(&joined))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    assert!(holds_foreign(&mock));
    assert!(
        stored(&mock, NAME, RecordType::TXT)
            .iter()
            .all(|(_, ttl)| *ttl == 600)
    );
    assert_eq!(add(&client, "mine").await.unwrap(), AddOutcome::Appended);
    assert!(holds_foreign(&mock));
    assert_eq!(
        remove(&client, "mine").await.unwrap(),
        RemoveOutcome::Removed
    );
    assert!(holds_foreign(&mock));
    assert_eq!(stored_txt(&mock, NAME).len(), 2);
}

/// The kept reading tells `"a" "b"` from `"ab"`, and a change of the cuts alone is a write
/// (`common::kept`).
#[tokio::test]
async fn rfc2136_kept_txt_tells_cuts_apart() {
    let (_mock, client) = setup().await;
    common::kept::tells_cuts_apart(&client, &zone(), "kept-cuts").await;
}

/// Writes in the joined reading keep the strings of a record they keep (`common::kept`).
#[tokio::test]
async fn rfc2136_kept_txt_joined_writes_keep_cuts() {
    let (_mock, client) = setup().await;
    common::kept::joined_writes_keep_cuts(&client, &zone(), "kept-joined").await;
}

/// An apex SOA and NS set for the SOA and apex tests: serial `serial`, TTL 3600; NS
/// `ns1.example.org.` and `ns2.example.net.`.
fn seed_apex(mock: &Rfc2136Mock, serial: u32) {
    let control = mock.control();
    control.add_record(mock_record(
        "example.org",
        RecordType::SOA,
        3600,
        &format!("ns1.example.org. admin.example.org. {serial} 7200 3600 1209600 300"),
    ));
    for target in ["ns1.example.org.", "ns2.example.net."] {
        control.add_record(mock_record("example.org", RecordType::NS, 3600, target));
    }
}

/// The SOA the mock holds, and its TTL.
fn stored_soa(mock: &Rfc2136Mock) -> (Soa, u32) {
    let records = stored(mock, "example.org", RecordType::SOA);
    assert_eq!(records.len(), 1, "{records:?}");
    let (rdata, ttl) = &records[0];
    let data = RecordData::from_wire(RecordType::SOA, rdata).unwrap();
    (Soa::from_data(&data).unwrap(), *ttl)
}

fn secs(ttl: u32) -> RrsetTtl {
    RrsetTtl::from_secs(ttl).unwrap()
}

async fn update_soa(client: &impl Provider, update: &SoaFields) -> Result<SetOutcome, Error> {
    tokio::time::timeout(SLOW, client.update_soa(&zone(), update))
        .await
        .expect("the operation is bounded")
}

/// `get_soa` reads every field and the TTL with one query; a zone without an SOA is
/// `Error::Protocol`, a refused query `Error::Forbidden`, a zone the server does not serve
/// `Error::ZoneNotFound`.
#[tokio::test]
async fn rfc2136_get_soa() {
    let (mock, client) = setup().await;
    let err = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    seed_apex(&mock, 2_026_120_901);
    mock.control().clear_calls();
    let fields = client.get_soa(&zone()).await.unwrap();
    assert_eq!(
        fields,
        SoaFields {
            mname: Some(TargetName::parse("ns1.example.org.").unwrap()),
            rname: Some(TargetName::parse("admin.example.org.").unwrap()),
            serial: Some(2_026_120_901),
            refresh: Some(7200),
            retry: Some(3600),
            expire: Some(1_209_600),
            minimum: Some(300),
            ttl: Some(secs(3600)),
        }
    );
    assert_eq!(ops_without_probes(&mock), [Op::Query]);
    assert_eq!(probes(&mock), 0);
    // A name inside the zone that is not its apex holds no SOA.
    let err = client.get_soa(&dn("sub.example.org")).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol, "{err:?}");
    // A zone the server does not serve: the mock refuses the query (its own invention), and a
    // NOTAUTH is a zone not found.
    mock.control().push(Fault::on(Op::Query).rcode(NOTAUTH));
    let err = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
    mock.control().refuse_queries(true);
    let err = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Forbidden, "{err:?}");
    mock.control().refuse_queries(false);
    mock.control().push(Fault::on(Op::Query).clear_aa());
    let err = client.get_soa(&zone()).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ZoneNotFound, "{err:?}");
}

/// Every field in turn: one UPDATE with the prerequisite of the SOA RR as read and the add of
/// the new one; the serial is the one read plus one where the update names none; the fields not
/// named keep their values; a repeat is `Unchanged` with no UPDATE. The mock matches the
/// prerequisite on an SOA an UPDATE wrote, as BIND and Knot DNS do
/// (`rfc2136_update_soa_after_a_prerequisite_the_server_fails` covers PowerDNS).
#[tokio::test]
async fn rfc2136_update_soa_fields() {
    let (mock, client) = setup().await;
    mock.control().lenient_soa_prerequisite(true);
    seed_apex(&mock, 100);
    let updates_of = |field: SoaField| -> SoaFields {
        let mut update = SoaFields::default();
        match field {
            SoaField::Mname => update.mname = Some(TargetName::parse("ns9.example.net.").unwrap()),
            SoaField::Rname => {
                update.rname = Some(TargetName::parse("first\\.last.example.org.").unwrap());
            }
            SoaField::Serial => update.serial = Some(1000),
            SoaField::Refresh => update.refresh = Some(7201),
            SoaField::Retry => update.retry = Some(901),
            SoaField::Expire => update.expire = Some(1_209_601),
            SoaField::Minimum => update.minimum = Some(301),
            SoaField::Ttl => update.ttl = Some(secs(7200)),
        }
        update
    };
    for field in SoaField::ALL {
        if field == SoaField::Ttl {
            // Not offered (PowerDNS 4.9.20 keeps the SOA's TTL): refused before any request.
            mock.control().clear_calls();
            let err = update_soa(&client, &updates_of(field)).await.unwrap_err();
            assert_eq!(
                err.unsupported_part(),
                Some(zonewright::OperationPart::SoaField(field))
            );
            assert!(mock.control().calls().is_empty());
            continue;
        }
        let (before, before_ttl) = stored_soa(&mock);
        let before_rdata = stored(&mock, "example.org", RecordType::SOA)[0].0.clone();
        let update = updates_of(field);
        mock.control().clear_calls();
        assert_eq!(
            update_soa(&client, &update).await.unwrap(),
            SetOutcome::Replaced,
            "{field}"
        );
        let (after, after_ttl) = stored_soa(&mock);
        let mut expected = before.clone();
        expected.serial = before.serial + 1;
        let mut expected_ttl = before_ttl;
        match field {
            SoaField::Mname => expected.mname = update.mname.clone().unwrap(),
            SoaField::Rname => expected.rname = update.rname.clone().unwrap(),
            SoaField::Serial => expected.serial = 1000,
            SoaField::Refresh => expected.refresh = 7201,
            SoaField::Retry => expected.retry = 901,
            SoaField::Expire => expected.expire = 1_209_601,
            SoaField::Minimum => expected.minimum = 301,
            SoaField::Ttl => expected_ttl = 7200,
        }
        assert_eq!(after, expected, "{field}");
        assert_eq!(after_ttl, expected_ttl, "{field}");
        // Read, one UPDATE, read back.
        assert_eq!(
            ops_without_probes(&mock),
            [Op::Query, Op::Update, Op::Query],
            "{field}"
        );
        let calls = update_calls(&mock);
        let call = &calls[0];
        assert_eq!(call.prereqs.len(), 1, "{field}");
        assert_eq!(
            (
                call.prereqs[0].class,
                call.prereqs[0].rtype,
                &call.prereqs[0].rdata
            ),
            (CLASS_IN, RecordType::SOA.code().unwrap(), &before_rdata),
            "{field}"
        );
        assert_eq!(call.updates.len(), 1, "{field}");
        assert_eq!(call.updates[0].class, CLASS_IN, "{field}");
        assert_eq!(call.updates[0].ttl, expected_ttl, "{field}");
        // The same update again: nothing to do.
        mock.control().clear_calls();
        assert_eq!(
            update_soa(&client, &update).await.unwrap(),
            SetOutcome::Unchanged,
            "{field}"
        );
        assert_eq!(updates(&mock), 0, "{field}");
    }
    // Several fields in one update, one UPDATE.
    mock.control().clear_calls();
    let several = SoaFields {
        refresh: Some(3600),
        minimum: Some(60),
        ..SoaFields::default()
    };
    assert_eq!(
        update_soa(&client, &several).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(updates(&mock), 1);
    let (after, ttl) = stored_soa(&mock);
    assert_eq!((after.refresh, after.minimum, ttl), (3600, 60, 3600));
}

/// Refused before any request: an empty update, the root or a wildcard as the zone, and the TTL
/// of the SOA rrset, which is not offered (`Unsupported`); every field of the RR is offered.
/// After the read and before any write: a serial that does not follow the one read.
#[tokio::test]
async fn rfc2136_update_soa_refusals() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    mock.control().clear_calls();
    let err = update_soa(&client, &SoaFields::default())
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    for ttl in [RrsetTtl::ProviderDefault, secs(300)] {
        let update = SoaFields {
            ttl: Some(ttl),
            ..SoaFields::default()
        };
        let err = update_soa(&client, &update).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported, "{update:?}: {err:?}");
    }
    let refresh = SoaFields {
        refresh: Some(7200),
        ..SoaFields::default()
    };
    for bad_zone in [DomainName::root(), dn("*.example.org")] {
        let err = client.update_soa(&bad_zone, &refresh).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
        let err = client.get_soa(&bad_zone).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    }
    assert!(mock.control().calls().is_empty());
    let caps = client.capabilities();
    for field in SoaField::ALL {
        assert_eq!(
            caps.can_update_soa(field),
            field != SoaField::Ttl,
            "{field}"
        );
    }
    // A smaller serial: read, nothing written.
    let smaller = SoaFields {
        serial: Some(99),
        ..SoaFields::default()
    };
    let err = update_soa(&client, &smaller).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(!err.maybe_applied());
    assert_eq!(ops_without_probes(&mock), [Op::Query]);
    assert_eq!(stored_soa(&mock).0.serial, 100);
}

/// The server answers the UPDATE with success and keeps the SOA as it was: the read after the
/// write finds the field without its value, `Error::Rejected` that may have been applied. A read
/// after the write that fails says the same.
#[tokio::test]
async fn rfc2136_update_soa_read_back() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let control = mock.control();
    control.push(Fault::on_write().rcode(NOERROR));
    let update = SoaFields {
        expire: Some(1_000_000),
        ..SoaFields::default()
    };
    let err = update_soa(&client, &update).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert!(err.maybe_applied());
    assert_eq!(stored_soa(&mock).0.expire, 1_209_600);
    assert_eq!(updates(&mock), 1);

    // The write is applied and every read after it fails.
    let after_write = control.clone();
    control.push(Fault::on_write().run(move || {
        after_write.push(Fault::on(Op::Query).rcode(SERVFAIL).times(10));
    }));
    let err = update_soa(&client, &update).await.unwrap_err();
    assert!(err.maybe_applied(), "{err:?}");
    assert_eq!(stored_soa(&mock).0.expire, 1_000_000);
}

/// The serial (RFC 1982, RFC 2136 section 3.4.2.2): a named greater one is sent as it is, also
/// across the wrap of 2^32; a named one equal to the one read is no change and the update
/// carries the serial read plus one; one exactly 2^31 away or smaller is refused after the
/// read. An SOA changed by another writer between the read and the write fails the
/// prerequisite, and the update runs once more from the read. The mock matches the prerequisite
/// on an SOA an UPDATE wrote, as BIND and Knot DNS do.
#[tokio::test]
async fn rfc2136_update_soa_serial_rules() {
    let (mock, client) = setup().await;
    mock.control().lenient_soa_prerequisite(true);
    seed_apex(&mock, 0xffff_fff0);
    let serial = |serial: u32| SoaFields {
        serial: Some(serial),
        ..SoaFields::default()
    };
    // Across the wrap.
    assert_eq!(
        update_soa(&client, &serial(5)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored_soa(&mock).0.serial, 5);
    // Equal: no change; with another field, the serial read plus one.
    assert_eq!(
        update_soa(&client, &serial(5)).await.unwrap(),
        SetOutcome::Unchanged
    );
    let equal_and_retry = SoaFields {
        serial: Some(5),
        retry: Some(1800),
        ..SoaFields::default()
    };
    assert_eq!(
        update_soa(&client, &equal_and_retry).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored_soa(&mock).0.serial, 6);
    // Exactly 2^31 away, and smaller: refused after the read.
    mock.control().clear_calls();
    for refused in [6u32.wrapping_add(1 << 31), 4] {
        let err = update_soa(&client, &serial(refused)).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput, "{refused}: {err:?}");
    }
    assert_eq!(updates(&mock), 0);

    // Another writer moves the serial between the read and the write: the prerequisite fails
    // (NXRRSET), the update runs again from a new read.
    let moved = mock_record(
        "example.org",
        RecordType::SOA,
        3600,
        "ns1.example.org. admin.example.org. 50 7200 1800 1209600 300",
    );
    mock.control().push(
        Fault::on_write()
            .foreign_delete("example.org.", RecordType::SOA.code().unwrap())
            .foreign_record(moved),
    );
    mock.control().clear_calls();
    let refresh = SoaFields {
        refresh: Some(3000),
        ..SoaFields::default()
    };
    assert_eq!(
        update_soa(&client, &refresh).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(updates(&mock), 2);
    let (soa, _) = stored_soa(&mock);
    assert_eq!((soa.serial, soa.refresh), (51, 3000));
}

/// A server that fails the prerequisite on the SOA it serves once an UPDATE replaced it, as
/// PowerDNS 4.9.20 does (observed on 2026-12-09, `tests/rfc2136_servers.rs`; the mock's default):
/// the second update reads the SOA again, finds it as read, and answers `Conflict` with nothing
/// written; the update is never sent without its prerequisite (design section 11.3, decision
/// 149). The layer runs it once more from a new read, which meets the same refusal; a named
/// serial changes nothing. A record change advances the serial, after which the prerequisite
/// holds again. An SOA another writer changed is still a conflict, and the update runs once more
/// from a new read.
#[tokio::test]
async fn rfc2136_update_soa_after_a_prerequisite_the_server_fails() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let refresh = |refresh: u32| SoaFields {
        refresh: Some(refresh),
        ..SoaFields::default()
    };
    assert_eq!(
        update_soa(&client, &refresh(7201)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(stored_soa(&mock).0.serial, 101);
    for update in [
        refresh(7202),
        SoaFields {
            refresh: Some(7202),
            serial: Some(102),
            ..SoaFields::default()
        },
        SoaFields {
            refresh: Some(7202),
            serial: Some(110),
            ..SoaFields::default()
        },
    ] {
        mock.control().clear_calls();
        let err = update_soa(&client, &update).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Conflict, "{update:?}: {err:?}");
        assert!(!err.maybe_applied(), "{update:?}");
        assert!(
            err.detail().unwrap().as_str().contains("SOA-EDIT"),
            "{update:?}: {err}"
        );
        // Read, the UPDATE the server fails, read again; once more from a new read.
        assert_eq!(
            ops_without_probes(&mock),
            [
                Op::Query,
                Op::Update,
                Op::Query,
                Op::Query,
                Op::Update,
                Op::Query
            ],
            "{update:?}"
        );
        let calls = update_calls(&mock);
        assert!(
            calls.iter().all(|call| call.prereqs.len() == 1),
            "{calls:?}"
        );
        assert!(calls.iter().all(|call| call.rcode == Some(NXRRSET)));
        let (soa, _) = stored_soa(&mock);
        assert_eq!((soa.serial, soa.refresh), (101, 7201), "{update:?}");
    }

    // A record change advances the serial: the prerequisite holds again.
    set(
        &client,
        &rrset("bump.example.org", RecordType::A, Some(300), &["192.0.2.1"]),
        Expect::Absent,
    )
    .await
    .unwrap();
    assert_eq!(stored_soa(&mock).0.serial, 102);
    mock.control().clear_calls();
    assert_eq!(
        update_soa(&client, &refresh(7203)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(updates(&mock), 1);
    assert_eq!(stored_soa(&mock).0.serial, 103);

    // Another writer changes the SOA between the read and the write: the second read differs,
    // the conflict stands, and the layer runs the update once more from a new read.
    let moved = mock_record(
        "example.org",
        RecordType::SOA,
        3600,
        "ns1.example.org. admin.example.org. 150 7200 1800 1209600 300",
    );
    mock.control().push(
        Fault::on_write()
            .foreign_delete("example.org.", RecordType::SOA.code().unwrap())
            .foreign_record(moved),
    );
    mock.control().clear_calls();
    assert_eq!(
        update_soa(&client, &refresh(3000)).await.unwrap(),
        SetOutcome::Replaced
    );
    assert_eq!(
        ops_without_probes(&mock),
        [
            Op::Query,
            Op::Update,
            Op::Query,
            Op::Query,
            Op::Update,
            Op::Query
        ]
    );
    let (soa, _) = stored_soa(&mock);
    assert_eq!((soa.serial, soa.retry, soa.refresh), (151, 1800, 3000));
}

/// The window the review of 0.5.0 named (M1): at a server that fails the prerequisite on an SOA it
/// holds unchanged, another writer outside UPDATE stores an SOA that keeps the serial (REFRESH
/// 2222) after the client's second read and before its next write attempt. No UPDATE without the
/// prerequisite is ever sent, so that SOA is not overwritten: the layer's run from a new read
/// fails its prerequisite on it and reads it changed, `Conflict`, nothing written; the other
/// writer's SOA stands. A write the client sent without the prerequisite in that window would
/// have replaced it, since its serial is greater.
#[tokio::test]
async fn rfc2136_update_soa_keeps_a_soa_written_after_the_second_read() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let refresh = |refresh: u32| SoaFields {
        refresh: Some(refresh),
        ..SoaFields::default()
    };
    assert_eq!(
        update_soa(&client, &refresh(7201)).await.unwrap(),
        SetOutcome::Replaced
    );
    let foreign = mock_record(
        "example.org",
        RecordType::SOA,
        3600,
        "ns1.example.org. admin.example.org. 101 2222 1800 1209600 300",
    );
    // The first write is failed by the server (the SOA an UPDATE wrote); its hook queues the
    // other writer's change for the next write, which is the layer's run from a new read. The
    // change lands after that read: the next attempt's prerequisite names what the client read.
    let control = mock.control().clone();
    mock.control().push(Fault::on_write().run(move || {
        control.push(
            Fault::on_write()
                .foreign_delete("example.org.", RecordType::SOA.code().unwrap())
                .foreign_record(foreign.clone()),
        );
    }));
    mock.control().clear_calls();
    let err = update_soa(&client, &refresh(7202)).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Conflict, "{err:?}");
    assert!(!err.maybe_applied());
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(
        calls.iter().all(|call| call.prereqs.len() == 1),
        "{calls:?}"
    );
    assert!(calls.iter().all(|call| call.rcode == Some(NXRRSET)));
    let (soa, _) = stored_soa(&mock);
    assert_eq!((soa.serial, soa.refresh), (101, 2222));
}

/// A new TTL for the apex NS rrset while one of its records stays is refused after the read and
/// before any UPDATE: Knot DNS 3.4.6 answers NOERROR to an NS RR added again with another TTL and
/// keeps the TTL (observed on 2026-12-09, `tests/rfc2136_servers.rs`). A disjoint set with a new
/// TTL is written; the TTL as read with a kept record is written.
#[tokio::test]
async fn rfc2136_apex_ns_ttl_change_keeping_a_record_is_refused() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let read = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let longer = read.clone().with_ttl(Some(secs(7200)));
    mock.control().clear_calls();
    let err = set(&client, &longer, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(!err.maybe_applied());
    assert_eq!(updates(&mock), 0);
    let one_more = rrset(
        "example.org",
        RecordType::NS,
        Some(7200),
        &["ns1.example.org.", "ns3.example.net."],
    );
    let err = set(&client, &one_more, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert_eq!(updates(&mock), 0);
    let disjoint = rrset(
        "example.org",
        RecordType::NS,
        Some(7200),
        &["ns5.example.net.", "ns6.example.net."],
    );
    assert_eq!(
        set(&client, &disjoint, Expect::Matches(&read))
            .await
            .unwrap(),
        SetOutcome::Replaced
    );
    let now = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    assert!(now.same_records(&disjoint));
    assert_eq!(now.ttl(), Some(secs(7200)));
}

/// The NS rrset at the apex under `Expect::Matches`: one UPDATE with the prerequisite of every
/// RR read, the adds of every member, then the deletion of each RR read that is not a member,
/// one RR at a time; never the deletion of the RRset. A repeat is `Unchanged`; an expectation
/// that does not hold is `PreconditionFailed` with no UPDATE.
#[tokio::test]
async fn rfc2136_apex_ns_replace() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let read = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let wanted = rrset(
        "example.org",
        RecordType::NS,
        None,
        &["ns1.example.org.", "ns3.example.net."],
    );
    mock.control().clear_calls();
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Replaced
    );
    let ns = RecordType::NS.code().unwrap();
    let calls = update_calls(&mock);
    assert_eq!(calls.len(), 1);
    let prereqs: Vec<(u16, u16, Vec<u8>)> = calls[0]
        .prereqs
        .iter()
        .map(|p| (p.class, p.rtype, p.rdata.clone()))
        .collect();
    assert_eq!(
        prereqs,
        [
            (CLASS_IN, ns, wire(RecordType::NS, "ns1.example.org.")),
            (CLASS_IN, ns, wire(RecordType::NS, "ns2.example.net.")),
        ]
    );
    let changes: Vec<(u16, u32, Vec<u8>)> = calls[0]
        .updates
        .iter()
        .map(|u| (u.class, u.ttl, u.rdata.clone()))
        .collect();
    assert_eq!(
        changes,
        [
            (CLASS_IN, 3600, wire(RecordType::NS, "ns1.example.org.")),
            (CLASS_IN, 3600, wire(RecordType::NS, "ns3.example.net.")),
            (CLASS_NONE, 0, wire(RecordType::NS, "ns2.example.net.")),
        ]
    );
    assert!(calls[0].updates.iter().all(|u| u.class != CLASS_ANY));
    assert_eq!(stored(&mock, "example.org", RecordType::NS), {
        let mut want = vec![
            (wire(RecordType::NS, "ns1.example.org."), 3600),
            (wire(RecordType::NS, "ns3.example.net."), 3600),
        ];
        want.sort();
        want
    });
    // Again: nothing to do.
    let now = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    mock.control().clear_calls();
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&now)).await.unwrap(),
        SetOutcome::Unchanged
    );
    // An expectation of the set before the change no longer holds.
    let err = set(&client, &read, Expect::Matches(&read))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PreconditionFailed, "{err:?}");
    assert_eq!(updates(&mock), 0);
}

/// A replacement of every RR leaves exactly the requested set, with the requested TTL; an NS RR
/// another writer adds between the read and the write fails the prerequisite, and the run from
/// the new read ends in `PreconditionFailed` with the foreign RR in place.
#[tokio::test]
async fn rfc2136_apex_ns_replace_is_exact() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    let read = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    let wanted = rrset(
        "example.org",
        RecordType::NS,
        Some(7200),
        &["ns3.example.net.", "ns4.example.net."],
    );
    assert_eq!(
        set(&client, &wanted, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Replaced
    );
    let mut want = vec![
        (wire(RecordType::NS, "ns3.example.net."), 7200),
        (wire(RecordType::NS, "ns4.example.net."), 7200),
    ];
    want.sort();
    assert_eq!(stored(&mock, "example.org", RecordType::NS), want);

    let now = get(&client, "example.org", RecordType::NS)
        .await
        .unwrap()
        .unwrap();
    mock.control()
        .push(Fault::on_write().foreign_record(mock_record(
            "example.org",
            RecordType::NS,
            7200,
            "ns9.example.net.",
        )));
    mock.control().clear_calls();
    let err = set(&client, &read, Expect::Matches(&now))
        .await
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PreconditionFailed, "{err:?}");
    assert_eq!(updates(&mock), 1);
    assert_eq!(stored(&mock, "example.org", RecordType::NS).len(), 3);
}

/// The apex steps of `tests/common/apex.rs` (the local-server runs use the same function) hold
/// against the mock, every step taken, and the restore of the live helpers puts back what a body
/// that stopped half-way changed (`common::apex::twin`). The mock matches the prerequisite on an
/// SOA an UPDATE wrote, as BIND and Knot DNS do; what the client does at a server that does not
/// is `rfc2136_update_soa_after_a_prerequisite_the_server_fails`.
#[tokio::test]
async fn rfc2136_apex_steps_hold_against_the_mock() {
    let (mock, client) = setup().await;
    mock.control().lenient_soa_prerequisite(true);
    seed_apex(&mock, 2_026_120_901);
    let control = mock.control();
    common::apex::twin(&client, &zone(), move || control.calls().len()).await;
    let mut want = vec![
        (wire(RecordType::NS, "ns1.example.org."), 3600),
        (wire(RecordType::NS, "ns2.example.net."), 3600),
    ];
    want.sort();
    assert_eq!(stored(&mock, "example.org", RecordType::NS), want);
}

/// A DS rrset at the name of a delegation is data of the parent side (RFC 4035 section
/// 3.1.4.1): the server answers for it with AA, so it is read, written, listed and deleted as
/// any other set; at the zone apex `set_rrset` refuses it before any request (decision 146),
/// and below the delegation the referral refuses it.
#[tokio::test]
async fn rfc2136_ds_at_a_delegation() {
    let (mock, client) = setup().await;
    seed_apex(&mock, 100);
    mock.control().add_record(mock_record(
        "sub.example.org",
        RecordType::NS,
        3600,
        "ns.other.example.net.",
    ));
    let digest = "2bb183af5f22588179a53b0a98631fad1a292118a1e5e5e2c2d8c9b9ee8a5b4e";
    let text = format!("12345 13 2 {digest}");
    let ds = rrset("sub.example.org", RecordType::DS, Some(3600), &[&text]);
    assert_eq!(
        set(&client, &ds, Expect::Absent).await.unwrap(),
        SetOutcome::Created
    );
    assert_eq!(
        stored(&mock, "sub.example.org", RecordType::DS),
        [(wire(RecordType::DS, &text), 3600)]
    );
    let read = get(&client, "sub.example.org", RecordType::DS)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, ds);
    assert_eq!(read.records()[0].as_str(), text);
    assert_eq!(
        set(&client, &ds, Expect::Matches(&read)).await.unwrap(),
        SetOutcome::Unchanged
    );
    let listing = client.list_rrsets(&zone()).await.unwrap();
    assert!(listing.rrsets.contains(&ds), "{listing:?}");
    // The NS rrset of the delegation is untouched.
    assert_eq!(stored(&mock, "sub.example.org", RecordType::NS).len(), 1);

    mock.control().clear_calls();
    let apex = rrset("example.org", RecordType::DS, None, &[&text]);
    let err = set(&client, &apex, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput, "{err:?}");
    assert!(mock.control().calls().is_empty());
    let below = rrset("x.sub.example.org", RecordType::DS, None, &[&text]);
    let err = set(&client, &below, Expect::Any).await.unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Rejected, "{err:?}");
    assert_eq!(updates(&mock), 0);

    assert_eq!(
        delete(
            &client,
            "sub.example.org",
            RecordType::DS,
            Expect::Matches(&read)
        )
        .await
        .unwrap(),
        DeleteOutcome::Deleted
    );
    assert!(stored(&mock, "sub.example.org", RecordType::DS).is_empty());
}
