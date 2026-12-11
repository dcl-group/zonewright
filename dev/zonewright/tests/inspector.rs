//! Tests of the propagation inspector against the mock DNS server.
#![cfg(feature = "inspector")]
// Test code: a failed assumption is a failed test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zonewright::dns01::{CnameError, CnameLookup, follow_cname};
use zonewright::inspector::{
    AddressRefusal, Answer, ChainEnd, Condition, DiscoveryFailure, Expectation, Inspector,
    InspectorConfig, InspectorError, IpFamilies, NameServer, NotAsked, NsDiscovery, NsSource,
    Question, ROOT_SERVERS, Report, WaitOptions,
};
use zonewright::{
    CharacterStrings, DomainName, Ds, RecordData, RecordType, Soa, Sshfp, TargetName, TxtBoundaries,
};
use zonewright_mock::dns::{
    Action, Change, Data, DnsMock, Fault, NOTIMP, NXDOMAIN, Proto, REFUSED, Role, SERVFAIL, TYPE_A,
    TYPE_AAAA, TYPE_CAA, TYPE_CNAME, TYPE_DS, TYPE_HTTPS, TYPE_MX, TYPE_NS, TYPE_PTR, TYPE_SOA,
    TYPE_SRV, TYPE_SVCB, TYPE_TLSA, TYPE_TXT,
};

const ZONE: &str = "example.test";
const CHALLENGE: &str = "_acme-challenge.example.test";

fn name(text: &str) -> DomainName {
    DomainName::parse(text).unwrap()
}

fn question(owner: &str, rtype: RecordType) -> Question {
    Question::new(name(owner), rtype)
}

fn parse(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

fn txt(value: &str) -> RecordData {
    parse(RecordType::TXT, &format!("\"{value}\""))
}

fn records(answer: &Answer) -> &[RecordData] {
    match answer {
        Answer::Records { records, .. } => records,
        other => panic!("expected records, got {other:?}"),
    }
}

async fn authoritative() -> DnsMock {
    let mock = DnsMock::start(Role::Authoritative).await;
    mock.serve_zone(ZONE);
    mock
}

fn static_config(servers: &[SocketAddr], query_timeout: Duration) -> InspectorConfig {
    let mut config = InspectorConfig::default();
    config.resolvers = Vec::new();
    config.discovery = NsDiscovery::Static(
        servers
            .iter()
            .map(|addr| NameServer::new(None, *addr))
            .collect(),
    );
    config.query_timeout = query_timeout;
    config
}

fn static_inspector(servers: &[SocketAddr]) -> Inspector {
    Inspector::new(static_config(servers, Duration::from_millis(500))).unwrap()
}

fn resolver_config(resolvers: &[SocketAddr]) -> InspectorConfig {
    let mut config = InspectorConfig::default();
    config.resolvers = resolvers.to_vec();
    config.query_timeout = Duration::from_millis(500);
    config
}

fn resolver_inspector(resolvers: &[SocketAddr]) -> Inspector {
    Inspector::new(resolver_config(resolvers)).unwrap()
}

/// A UDP port with nothing behind it that answers: bound, never read.
async fn silent_socket() -> tokio::net::UdpSocket {
    tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------------------------
// Values

#[tokio::test]
async fn values_seen_in_dns_equal_the_parsed_canonical_values() {
    let mock = authoritative().await;
    let long: Vec<u8> = (0..600)
        .map(|i| b'a' + u8::try_from(i % 26).unwrap())
        .collect();
    let long_text = String::from_utf8(long.clone()).unwrap();
    let tlsa_hash = [0xabu8; 32];
    let mut tlsa = vec![3, 1, 1];
    tlsa.extend_from_slice(&tlsa_hash);
    let mut caa = vec![0, 5];
    caa.extend_from_slice(b"issue");
    caa.extend_from_slice(b"ca.example.net");
    let mut caa_critical = vec![128, 5];
    caa_critical.extend_from_slice(b"issue");
    caa_critical.extend_from_slice(b";");
    // HTTPS: priority 1, target ".", alpn=h2,h3, port=8443.
    let https = vec![
        0, 1, 0, 0, 1, 0, 6, 2, b'h', b'2', 2, b'h', b'3', 0, 3, 0, 2, 0x20, 0xfb,
    ];
    // SVCB in alias mode: priority 0, target svc.example.net (uncompressed, as RFC 9460 says).
    let mut svcb = vec![0, 0];
    svcb.extend_from_slice(b"\x03svc\x07example\x03net\x00");
    let sshfp = vec![4, 2, 0x12, 0x34, 0xab];

    // (owner label, type code, served data, the text a provider would return)
    let cases: Vec<(&str, u16, Data, String)> = vec![
        (
            "txt-multi",
            TYPE_TXT,
            Data::txt(&[b"v=spf1 ", b"include:example.net ", b"-all"]),
            "\"v=spf1 include:example.net -all\"".to_owned(),
        ),
        (
            "txt-split-text",
            TYPE_TXT,
            Data::txt(&[b"ab", b"cd"]),
            "\"a\" \"bcd\"".to_owned(),
        ),
        (
            "txt-long",
            TYPE_TXT,
            Data::txt(&[&long[..255], &long[255..510], &long[510..]]),
            format!("\"{long_text}\""),
        ),
        (
            "txt-bytes",
            TYPE_TXT,
            Data::txt(&[b"\x00\xff\"\\ x"]),
            "\"\\000\\255\\\"\\\\ x\"".to_owned(),
        ),
        (
            "mx",
            TYPE_MX,
            Data::Mx(10, "Mail.Example.Test".to_owned()),
            "10 mail.example.test".to_owned(),
        ),
        (
            "null-mx",
            TYPE_MX,
            Data::Mx(0, ".".to_owned()),
            "0 .".to_owned(),
        ),
        (
            "srv",
            TYPE_SRV,
            Data::Srv(10, 5, 443, "srv.example.test".to_owned()),
            "10 5 443 srv.example.test.".to_owned(),
        ),
        (
            "caa",
            TYPE_CAA,
            Data::Raw(caa),
            "0 issue \"ca.example.net\"".to_owned(),
        ),
        (
            "caa-critical",
            TYPE_CAA,
            Data::Raw(caa_critical),
            "128 issue \";\"".to_owned(),
        ),
        (
            "tlsa",
            TYPE_TLSA,
            Data::Raw(tlsa),
            format!("3 1 1 {}", "AB".repeat(32)),
        ),
        (
            "https",
            TYPE_HTTPS,
            Data::Raw(https),
            "1 . port=8443 alpn=h2,h3".to_owned(),
        ),
        (
            "svcb",
            TYPE_SVCB,
            Data::Raw(svcb),
            "0 svc.example.net".to_owned(),
        ),
        ("a", TYPE_A, Data::a([192, 0, 2, 1]), "192.0.2.1".to_owned()),
        (
            "aaaa",
            TYPE_AAAA,
            Data::aaaa("2001:db8::1".parse().unwrap()),
            "2001:0DB8:0:0::1".to_owned(),
        ),
        (
            "cname",
            TYPE_CNAME,
            Data::name("Target.Example.Test"),
            "target.example.test.".to_owned(),
        ),
        (
            "ns",
            TYPE_NS,
            Data::name("ns1.example.test"),
            "ns1.example.test".to_owned(),
        ),
        (
            "ptr",
            TYPE_PTR,
            Data::name("host.example.test"),
            "host.example.test.".to_owned(),
        ),
        (
            "soa",
            TYPE_SOA,
            Data::Soa {
                mname: "ns1.example.test".to_owned(),
                rname: "hostmaster.example.test".to_owned(),
                serial: 2026111401,
                refresh: 3600,
                retry: 600,
                expire: 1_209_600,
                minimum: 300,
            },
            "ns1.example.test. hostmaster.example.test. 2026111401 3600 600 1209600 300".to_owned(),
        ),
        ("sshfp", 44, Data::Raw(sshfp), "4 2 1234AB".to_owned()),
        (
            "unknown",
            65280,
            Data::Raw(vec![1, 2, 3]),
            "\\# 3 010203".to_owned(),
        ),
    ];
    // NS below the apex would be a delegation; the NS case lives at the apex.
    let owner_of = |label: &str, code: u16| {
        if code == TYPE_NS {
            ZONE.to_owned()
        } else {
            format!("{label}.{ZONE}")
        }
    };
    for (label, code, served, _) in &cases {
        mock.add(&owner_of(label, *code), *code, 300, served.clone());
    }
    let inspector = static_inspector(&[mock.addr()]);
    for (label, code, _, text) in &cases {
        let rtype = RecordType::from_code(*code);
        let owner = owner_of(label, *code);
        let answer = inspector
            .query_server(mock.addr(), &question(&owner, rtype))
            .await;
        let expected = RecordData::parse(rtype, text)
            .unwrap_or_else(|err| panic!("{label}: the provider text does not parse: {err}"));
        assert_eq!(records(&answer), &[expected], "{label}");
    }
}

/// SOA and SSHFP data seen at a server read through their typed views as the values a provider
/// client returns (design section 4.3).
#[tokio::test]
async fn soa_and_sshfp_read_through_their_typed_views() {
    let mock = authoritative().await;
    mock.add(
        ZONE,
        TYPE_SOA,
        300,
        Data::Soa {
            mname: "ns1.example.test".to_owned(),
            rname: "hostmaster.example.test".to_owned(),
            serial: 4_294_967_295,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: 60,
        },
    );
    let sshfp_owner = format!("host.{ZONE}");
    mock.add(&sshfp_owner, 44, 300, Data::Raw(vec![1, 2, 0xde, 0xad]));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(ZONE, RecordType::SOA))
        .await;
    let soa = Soa::from_data(&records(&answer)[0]).unwrap();
    assert_eq!(soa.mname, TargetName::parse("ns1.example.test.").unwrap());
    assert_eq!(soa.rname.as_str(), "hostmaster.example.test.");
    assert_eq!(
        (soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum),
        (4_294_967_295, 7200, 900, 1_209_600, 60)
    );
    assert_eq!(soa.to_data().unwrap(), records(&answer)[0]);
    let answer = inspector
        .query_server(mock.addr(), &question(&sshfp_owner, RecordType::SSHFP))
        .await;
    let sshfp = Sshfp::from_data(&records(&answer)[0]).unwrap();
    assert_eq!(
        sshfp,
        Sshfp {
            algorithm: 1,
            fingerprint_type: 2,
            fingerprint: vec![0xde, 0xad],
        }
    );
}

/// An expectation of the kept reading compares its values with the character-strings each record
/// was served in; the joined reading sees one value, and refuses a value with strings of its
/// own (design section 8.6).
#[tokio::test]
async fn kept_expectations_compare_the_strings_each_record_was_served_in() {
    let mock = authoritative().await;
    let owner = format!("printer._ipp._tcp.{ZONE}");
    mock.add(
        &owner,
        TYPE_TXT,
        300,
        Data::txt(&[b"txtvers=1", b"rp=printers/1"]),
    );
    mock.add(
        &owner,
        TYPE_TXT,
        300,
        Data::txt(&[b"txtvers=1rp=printers/1"]),
    );
    let kept = |parts: &[&str]| {
        CharacterStrings::new(parts.iter().map(|p| p.as_bytes()))
            .unwrap()
            .to_data()
            .unwrap()
    };
    let attributes = kept(&["txtvers=1", "rp=printers/1"]);
    let whole = kept(&["txtvers=1rp=printers/1"]);
    let inspector = static_inspector(&[mock.addr()]);
    // Joined: one value, the two records as served beside it.
    let answer = inspector
        .query_server(mock.addr(), &question(&owner, RecordType::TXT))
        .await;
    assert_eq!(records(&answer), std::slice::from_ref(&whole));
    let Answer::Records { served_txt, .. } = &answer else {
        panic!("expected records");
    };
    let mut served: Vec<RecordData> = served_txt
        .iter()
        .map(|s| s.strings().to_data().unwrap())
        .collect();
    served.sort();
    let mut both = vec![attributes.clone(), whole.clone()];
    both.sort();
    assert_eq!(served, both);
    assert!(
        served_txt
            .iter()
            .any(|s| s.strings().strings() == [b"txtvers=1".to_vec(), b"rp=printers/1".to_vec()])
    );
    let mut options = WaitOptions::new(Duration::from_secs(5));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let expect = |condition: Condition, txt: TxtBoundaries| {
        Expectation::new(question(&owner, RecordType::TXT), condition).with_txt_boundaries(txt)
    };
    // Kept: both records, each in its strings.
    for condition in [
        Condition::Exact(both.clone()),
        Condition::Present(vec![attributes.clone()]),
        Condition::Absent(vec![kept(&["txtvers=1rp=", "printers/1"])]),
    ] {
        let report = inspector
            .wait(
                &name(ZONE),
                &[expect(condition.clone(), TxtBoundaries::Kept)],
                &options,
            )
            .await
            .unwrap_or_else(|e| panic!("{condition:?}: {e:?}"));
        assert!(report.servers.iter().all(|s| s.satisfied));
    }
    // Joined: one value, whatever its strings.
    let report = inspector
        .wait(
            &name(ZONE),
            &[expect(
                Condition::Exact(vec![whole.clone()]),
                TxtBoundaries::Joined,
            )],
            &options,
        )
        .await
        .unwrap();
    assert!(report.servers.iter().all(|s| s.satisfied));
    // Kept: other cuts of the same value are not there.
    let mut once = WaitOptions::new(Duration::ZERO);
    once.interval = WaitOptions::MIN_INTERVAL;
    let result = inspector
        .wait(
            &name(ZONE),
            &[expect(
                Condition::Present(vec![kept(&["txtvers=1rp=", "printers/1"])]),
                TxtBoundaries::Kept,
            )],
            &once,
        )
        .await;
    assert!(
        matches!(result, Err(InspectorError::Timeout { .. })),
        "{result:?}"
    );
    // A joined expectation with a value of the kept reading: refused, nothing asked.
    let before = mock.log().len();
    let result = inspector
        .wait(
            &name(ZONE),
            &[expect(
                Condition::Present(vec![attributes]),
                TxtBoundaries::Joined,
            )],
            &options,
        )
        .await;
    assert!(
        matches!(result, Err(InspectorError::InvalidInput { .. })),
        "{result:?}"
    );
    assert_eq!(mock.log().len(), before);
}

#[tokio::test]
async fn rrsets_are_deduplicated_sorted_and_carry_the_smallest_ttl() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 300, Data::txt(&[b"b"]));
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"a"]));
    mock.add(CHALLENGE, TYPE_TXT, 120, Data::txt(&[b"b"]));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    let Answer::Records { ttl, records, .. } = answer else {
        panic!("expected records");
    };
    assert_eq!(ttl.as_secs(), 60);
    assert_eq!(records, vec![txt("a"), txt("b")]);
}

// ---------------------------------------------------------------------------------------------
// Transport

#[tokio::test]
async fn a_truncated_answer_is_repeated_over_tcp() {
    let mock = authoritative().await;
    let chunk = vec![b'x'; 255];
    for i in 0..4u8 {
        let mut first = chunk.clone();
        first[0] = b'0' + i;
        mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[&first, &chunk]));
    }
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer).len(), 4);
    let log = mock.log();
    assert_eq!(
        log.iter().map(|q| q.proto).collect::<Vec<_>>(),
        vec![Proto::Udp, Proto::Tcp]
    );
    assert_eq!(log[0].edns_payload, Some(1232));

    // The TC bit alone, on a small answer, also moves the question to TCP.
    mock.clear_log();
    mock.add(
        &format!("small.{ZONE}"),
        TYPE_A,
        60,
        Data::a([192, 0, 2, 1]),
    );
    mock.push(Fault::new(Action::Truncate));
    let answer = inspector
        .query_server(
            mock.addr(),
            &question(&format!("small.{ZONE}"), RecordType::A),
        )
        .await;
    assert_eq!(records(&answer), &[parse(RecordType::A, "192.0.2.1")]);
    assert_eq!(mock.log().len(), 2);
}

#[tokio::test]
async fn large_answers_over_tcp_are_accepted_up_to_the_tcp_limit() {
    let mock = authoritative().await;
    let chunk = vec![b'y'; 255];
    for i in 0..40u8 {
        let mut first = chunk.clone();
        first[0] = i;
        mock.add(
            CHALLENGE,
            TYPE_TXT,
            60,
            Data::txt(&[&first, &chunk, &chunk]),
        );
    }
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer).len(), 40);
}

#[tokio::test]
async fn formerr_to_an_edns_query_is_repeated_once_without_edns() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock.push(Fault::new(Action::FormErrOnEdns));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer), &[txt("v")]);
    let log = mock.log();
    let edns: Vec<bool> = log.iter().map(|q| q.edns).collect();
    assert_eq!(edns, vec![true, false]);
    assert_ne!(log[0].id, log[1].id, "the repeat has an ID of its own");
    assert_eq!(log[0].source, log[1].source, "one socket per question");

    // A server that answers FORMERR also without EDNS is not asked a third time.
    mock.clear_log();
    mock.push(Fault::new(Action::Rcode(1)).always());
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(answer, Answer::Failed("response code 1".to_owned()));
    assert_eq!(mock.log().len(), 2);
}

/// A question that has no answer when half of the query timeout has passed is sent once more,
/// without EDNS, from the same socket and with an ID of its own.
#[tokio::test]
async fn a_question_whose_datagram_is_dropped_is_sent_again_without_edns() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let timeout = Duration::from_millis(600);
    let inspector = Inspector::new(static_config(&[mock.addr()], timeout)).unwrap();
    let q = question(CHALLENGE, RecordType::TXT);

    // The first datagram is dropped, the second answered.
    mock.push(Fault::new(Action::Drop).proto(Proto::Udp));
    let started = Instant::now();
    let answer = inspector.query_server(mock.addr(), &q).await;
    let elapsed = started.elapsed();
    assert_eq!(records(&answer), &[txt("v")]);
    assert!(elapsed >= timeout / 2, "sent again too early: {elapsed:?}");
    let log = mock.log();
    assert_eq!(
        log.iter().map(|q| (q.proto, q.edns)).collect::<Vec<_>>(),
        vec![(Proto::Udp, true), (Proto::Udp, false)]
    );
    assert_ne!(
        log[0].id, log[1].id,
        "the second datagram has an ID of its own"
    );
    assert_eq!(log[0].source, log[1].source, "one socket per question");

    // The answer to the second datagram is truncated: the question goes to TCP in the form
    // the server answered, without EDNS and with the ID of the second datagram.
    mock.clear_log();
    mock.push(Fault::new(Action::Drop).proto(Proto::Udp));
    mock.push(Fault::new(Action::Truncate).proto(Proto::Udp));
    let answer = inspector.query_server(mock.addr(), &q).await;
    assert_eq!(records(&answer), &[txt("v")]);
    let log = mock.log();
    assert_eq!(
        log.iter().map(|q| (q.proto, q.edns)).collect::<Vec<_>>(),
        vec![(Proto::Udp, true), (Proto::Udp, false), (Proto::Tcp, false)]
    );
    assert_eq!(log[1].id, log[2].id);

    // A server that answers nothing is sent two datagrams and no third, and the question
    // still ends at the query timeout.
    mock.clear_log();
    mock.set_silent(true);
    let started = Instant::now();
    let answer = inspector.query_server(mock.addr(), &q).await;
    let elapsed = started.elapsed();
    assert_eq!(answer, Answer::Timeout);
    assert!(elapsed >= timeout && elapsed < timeout * 3, "{elapsed:?}");
    assert_eq!(
        mock.log()
            .iter()
            .map(|q| (q.proto, q.edns))
            .collect::<Vec<_>>(),
        vec![(Proto::Udp, true), (Proto::Udp, false)]
    );
}

#[tokio::test]
async fn spoofed_datagrams_are_ignored() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let mut config = static_config(&[mock.addr()], Duration::from_millis(300));
    config.query_timeout = Duration::from_millis(300);
    let inspector = Inspector::new(config).unwrap();
    let q = question(CHALLENGE, RecordType::TXT);

    for spoof in [
        Action::WrongId { then_answer: true },
        Action::WrongQuestion { then_answer: true },
        Action::OtherSource { then_answer: true },
    ] {
        mock.push(Fault::new(spoof.clone()).proto(Proto::Udp));
        let answer = inspector.query_server(mock.addr(), &q).await;
        assert_eq!(records(&answer), &[txt("v")], "{spoof:?} then the answer");
    }
    for spoof in [
        Action::WrongId { then_answer: false },
        Action::WrongQuestion { then_answer: false },
        Action::OtherSource { then_answer: false },
    ] {
        // Both datagrams of the question meet the fault: the second one is sent when half of
        // the query timeout has passed without an acceptable answer.
        mock.clear_log();
        mock.push(Fault::new(spoof.clone()).proto(Proto::Udp).times(2));
        let started = Instant::now();
        let answer = inspector.query_server(mock.addr(), &q).await;
        assert_eq!(answer, Answer::Timeout, "{spoof:?} alone");
        assert!(started.elapsed() < Duration::from_millis(1500));
        assert_eq!(mock.log().len(), 2, "{spoof:?} alone");
    }
}

#[tokio::test]
async fn an_off_topic_tcp_answer_fails_the_question() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock.push(Fault::new(Action::Truncate).proto(Proto::Udp));
    mock.push(Fault::new(Action::WrongQuestion { then_answer: false }).proto(Proto::Tcp));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert!(matches!(answer, Answer::Failed(detail) if detail.contains("TCP")));
}

/// An HTTPS record in service mode (priority not 0) must be self-consistent, RFC 9460 section
/// 2.4.3: `no-default-alpn` without `alpn` is refused, so the answer for that question at that
/// server is `Failed`. In alias mode (priority 0) the parameters are ignored and the record is
/// read as records.
#[tokio::test]
async fn an_inconsistent_https_record_fails_the_question_in_service_mode_only() {
    let mock = authoritative().await;
    // Priority 1, target ".", no-default-alpn (key 2, length 0) and no alpn.
    mock.add(
        "svc.example.test",
        TYPE_HTTPS,
        60,
        Data::Raw(vec![0, 1, 0, 0, 2, 0, 0]),
    );
    // The same parameter at priority 0 (alias mode).
    mock.add(
        "alias.example.test",
        TYPE_HTTPS,
        60,
        Data::Raw(vec![0, 0, 0, 0, 2, 0, 0]),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let service = inspector
        .query_server(
            mock.addr(),
            &question("svc.example.test", RecordType::HTTPS),
        )
        .await;
    assert!(matches!(service, Answer::Failed(_)), "{service:?}");
    let alias = inspector
        .query_server(
            mock.addr(),
            &question("alias.example.test", RecordType::HTTPS),
        )
        .await;
    assert_eq!(records(&alias).len(), 1, "{alias:?}");
}

/// An HTTPS record whose `mandatory` value lists its keys out of the strictly increasing order
/// the wire format requires (RFC 9460 section 8) is malformed: the answer for that question at
/// that server is `Failed`, as for any RDATA that cannot be read, and the same record with the
/// keys in order is read.
#[tokio::test]
async fn an_https_record_with_unordered_mandatory_keys_fails_the_question() {
    let mock = authoritative().await;
    // Priority 1, target ".", mandatory (key 0), alpn="h2" (key 1), port=443 (key 3).
    let record = |mandatory: [u8; 4]| {
        let mut rdata = vec![0, 1, 0, 0, 0, 0, 4];
        rdata.extend_from_slice(&mandatory);
        rdata.extend_from_slice(&[0, 1, 0, 3, 2, b'h', b'2', 0, 3, 0, 2, 1, 0xbb]);
        Data::Raw(rdata)
    };
    mock.add("bad.example.test", TYPE_HTTPS, 60, record([0, 3, 0, 1]));
    mock.add("good.example.test", TYPE_HTTPS, 60, record([0, 1, 0, 3]));
    let inspector = static_inspector(&[mock.addr()]);
    let bad = inspector
        .query_server(
            mock.addr(),
            &question("bad.example.test", RecordType::HTTPS),
        )
        .await;
    assert!(
        matches!(&bad, Answer::Failed(detail) if detail.contains("mandatory")),
        "{bad:?}"
    );
    let good = inspector
        .query_server(
            mock.addr(),
            &question("good.example.test", RecordType::HTTPS),
        )
        .await;
    assert_eq!(
        records(&good),
        [parse(
            RecordType::HTTPS,
            "1 . mandatory=alpn,port alpn=\"h2\" port=443"
        )],
        "{good:?}"
    );
}

#[tokio::test]
async fn malformed_and_oversized_answers_fail_the_question() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector = static_inspector(&[mock.addr()]);
    let q = question(CHALLENGE, RecordType::TXT);
    mock.push(Fault::new(Action::Malformed));
    assert!(matches!(
        inspector.query_server(mock.addr(), &q).await,
        Answer::Failed(detail) if detail.contains("decoded")
    ));
    mock.push(Fault::new(Action::Oversized));
    assert!(matches!(
        inspector.query_server(mock.addr(), &q).await,
        Answer::Failed(detail) if detail.contains("4096")
    ));
    // A record of the asked type whose RDATA is malformed for that type.
    mock.push(Fault::new(Action::Extra(vec![
        zonewright_mock::dns::Record::new(CHALLENGE, TYPE_TXT, 60, Data::Raw(vec![5, b'a'])),
    ])));
    assert!(matches!(
        inspector.query_server(mock.addr(), &q).await,
        Answer::Failed(_)
    ));
}

#[tokio::test]
async fn every_question_uses_a_new_socket_and_the_right_recursion_flag() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector = static_inspector(&[mock.addr()]);
    let q = question(CHALLENGE, RecordType::TXT);
    for _ in 0..5 {
        inspector.query_server(mock.addr(), &q).await;
    }
    let log = mock.log();
    let mut ports: Vec<u16> = log.iter().map(|q| q.source.port()).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 5, "a new source port per question");
    assert!(log.iter().all(|q| !q.recursion_desired));

    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector = resolver_inspector(&[resolver.addr()]);
    inspector.query_recursive(&q).await;
    assert!(resolver.log().iter().all(|q| q.recursion_desired));
}

// ---------------------------------------------------------------------------------------------
// Classification over the wire

#[tokio::test]
async fn answers_are_classified_per_the_design() {
    let mock = authoritative().await;
    mock.add(&format!("www.{ZONE}"), TYPE_A, 60, Data::a([192, 0, 2, 1]));
    mock.add(
        &format!("alias.{ZONE}"),
        TYPE_CNAME,
        60,
        Data::name("elsewhere.example.net"),
    );
    mock.add(
        &format!("sub.{ZONE}"),
        TYPE_NS,
        60,
        Data::name("ns.sub.example.test"),
    );
    mock.add(
        &format!("ns.sub.{ZONE}"),
        TYPE_A,
        60,
        Data::a([192, 0, 2, 53]),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let ask = |owner: String, rtype: RecordType| {
        let inspector = &inspector;
        let addr = mock.addr();
        async move { inspector.query_server(addr, &question(&owner, rtype)).await }
    };
    assert_eq!(
        ask(format!("www.{ZONE}"), RecordType::TXT).await,
        Answer::NoData
    );
    assert_eq!(
        ask(format!("nope.{ZONE}"), RecordType::A).await,
        Answer::NxDomain
    );
    assert_eq!(
        ask(format!("alias.{ZONE}"), RecordType::TXT).await,
        Answer::Cname(TargetName::parse("elsewhere.example.net.").unwrap())
    );
    // A name below a delegation gets a referral.
    assert_eq!(
        ask(format!("x.sub.{ZONE}"), RecordType::A).await,
        Answer::NotAuthoritative
    );
    // A name outside the served zone is refused.
    assert_eq!(
        ask("other.example".to_owned(), RecordType::A).await,
        Answer::Refused
    );
    mock.push(Fault::new(Action::Rcode(SERVFAIL)));
    assert_eq!(
        ask(format!("www.{ZONE}"), RecordType::A).await,
        Answer::ServFail
    );
    mock.push(Fault::new(Action::Rcode(REFUSED)));
    assert_eq!(
        ask(format!("www.{ZONE}"), RecordType::A).await,
        Answer::Refused
    );
    mock.push(Fault::new(Action::Rcode(NOTIMP)));
    assert_eq!(
        ask(format!("www.{ZONE}"), RecordType::A).await,
        Answer::Failed("response code 4".to_owned())
    );
    mock.push(Fault::new(Action::NotAuthoritative));
    assert_eq!(
        ask(format!("www.{ZONE}"), RecordType::A).await,
        Answer::NotAuthoritative
    );
    // Types that cannot be asked are refused without a query.
    mock.clear_log();
    assert!(matches!(
        ask(ZONE.to_owned(), RecordType::ALIAS).await,
        Answer::Failed(_)
    ));
    assert!(matches!(
        ask(ZONE.to_owned(), RecordType::from_code(255)).await,
        Answer::Failed(_)
    ));
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn a_silent_server_times_out_and_a_closed_port_fails() {
    let silent = silent_socket().await;
    let silent_addr = silent.local_addr().unwrap();
    let closed_addr = {
        let socket = silent_socket().await;
        socket.local_addr().unwrap()
    };
    let inspector =
        Inspector::new(static_config(&[silent_addr], Duration::from_millis(300))).unwrap();
    let q = question(CHALLENGE, RecordType::TXT);
    let started = Instant::now();
    assert_eq!(
        inspector.query_server(silent_addr, &q).await,
        Answer::Timeout
    );
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    // A closed port answers with ICMP; the question fails (or times out where ICMP is
    // filtered), and never succeeds.
    let answer = inspector.query_server(closed_addr, &q).await;
    assert!(
        matches!(answer, Answer::Failed(_) | Answer::Timeout),
        "{answer:?}"
    );
}

#[tokio::test]
async fn resolver_answers_follow_cname_chains_within_bounds() {
    let resolver = DnsMock::start(Role::Recursive).await;
    let start = "start.example.test";
    let make_chain = |links: usize, prefix: &str| {
        for i in 0..links {
            let owner = if i == 0 {
                format!("{prefix}.example.test")
            } else {
                format!("{prefix}{i}.example.test")
            };
            resolver.add(
                &owner,
                TYPE_CNAME,
                60,
                Data::name(&format!("{prefix}{}.example.test", i + 1)),
            );
        }
        resolver.add(
            &format!("{prefix}{links}.example.test"),
            TYPE_A,
            60,
            Data::a([192, 0, 2, 9]),
        );
    };
    make_chain(8, "start");
    make_chain(9, "long");
    resolver.add(
        "loop.example.test",
        TYPE_CNAME,
        60,
        Data::name("back.example.test"),
    );
    resolver.add(
        "back.example.test",
        TYPE_CNAME,
        60,
        Data::name("loop.example.test"),
    );
    let inspector = resolver_inspector(&[resolver.addr()]);
    let one = |owner: &str| {
        let q = question(owner, RecordType::A);
        let inspector = &inspector;
        async move { inspector.query_recursive(&q).await.remove(0).1 }
    };
    assert_eq!(
        records(&one(start).await),
        &[parse(RecordType::A, "192.0.2.9")]
    );
    assert!(matches!(one("long.example.test").await, Answer::Failed(d) if d.contains("longer")));
    assert!(matches!(one("loop.example.test").await, Answer::Failed(d) if d.contains("loops")));
}

#[tokio::test]
async fn query_recursive_asks_every_resolver_and_keeps_their_order() {
    let r1 = DnsMock::start(Role::Recursive).await;
    let r2 = DnsMock::start(Role::Recursive).await;
    r1.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    r2.set_delay(Some(Duration::from_millis(100)));
    let inspector = resolver_inspector(&[r2.addr(), r1.addr()]);
    let answers = inspector
        .query_recursive(&question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(answers.len(), 2);
    assert_eq!(answers[0], (r2.addr(), Answer::NxDomain));
    assert_eq!(answers[1].0, r1.addr());
    assert_eq!(records(&answers[1].1), &[txt("v")]);
}

// ---------------------------------------------------------------------------------------------
// Discovery

async fn delegation_resolver(addresses: &[[u8; 4]]) -> DnsMock {
    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.net"));
    resolver.add(ZONE, TYPE_NS, 300, Data::name("ns2.example.net"));
    // NS records of another owner in the same data are never taken.
    resolver.add("example.net", TYPE_NS, 300, Data::name("ns.other.example"));
    for (i, ip) in addresses.iter().enumerate() {
        let host = if i % 2 == 0 {
            "ns1.example.net"
        } else {
            "ns2.example.net"
        };
        resolver.add(host, TYPE_A, 300, Data::a(*ip));
    }
    resolver
}

#[tokio::test]
async fn discovery_through_resolvers_returns_every_address_on_port_53() {
    let resolver = delegation_resolver(&[[192, 0, 2, 1], [198, 51, 100, 2], [192, 0, 2, 3]]).await;
    let inspector = resolver_inspector(&[resolver.addr()]);
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    let found: Vec<(String, String)> = servers
        .iter()
        .map(|s| {
            (
                s.name.as_ref().unwrap().as_str().to_owned(),
                s.query_addr().unwrap().to_string(),
            )
        })
        .collect();
    assert_eq!(
        found,
        vec![
            ("ns1.example.net.".to_owned(), "192.0.2.1:53".to_owned()),
            ("ns1.example.net.".to_owned(), "192.0.2.3:53".to_owned()),
            ("ns2.example.net.".to_owned(), "198.51.100.2:53".to_owned()),
        ]
    );
    // Cached: no further queries.
    let before = resolver.log().len();
    inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(resolver.log().len(), before);
}

/// Each server as (NS name, address, reason it is not asked).
fn rows(servers: &[NameServer]) -> Vec<(String, Option<String>, Option<NotAsked>)> {
    servers
        .iter()
        .map(|s| {
            (
                s.name.as_ref().unwrap().as_str().to_owned(),
                s.addr.map(|a| a.to_string()),
                s.not_asked,
            )
        })
        .collect()
}

fn row(
    ns: &str,
    addr: Option<&str>,
    reason: Option<NotAsked>,
) -> (String, Option<String>, Option<NotAsked>) {
    (ns.to_owned(), addr.map(str::to_owned), reason)
}

#[tokio::test]
async fn private_and_loopback_name_servers_are_reported_not_asked_by_default() {
    // ns1: 127.0.0.1 and 192.0.2.5; ns2: 10.0.0.7.
    let resolver = delegation_resolver(&[[127, 0, 0, 1], [10, 0, 0, 7], [192, 0, 2, 5]]).await;
    let inspector = resolver_inspector(&[resolver.addr()]);
    let refused = |reason| Some(NotAsked::AddressRefused(reason));
    // Every refused address is a row with its reason; nothing is left out.
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(
        rows(&servers),
        vec![
            row(
                "ns1.example.net.",
                Some("127.0.0.1:53"),
                refused(AddressRefusal::Loopback)
            ),
            row("ns1.example.net.", Some("192.0.2.5:53"), None),
            row(
                "ns2.example.net.",
                Some("10.0.0.7:53"),
                refused(AddressRefusal::Private)
            ),
        ]
    );

    // The option admits private addresses; loopback stays refused.
    let mut config = resolver_config(&[resolver.addr()]);
    config.allow_private_addresses = true;
    let inspector = Inspector::new(config).unwrap();
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    let addrs: Vec<String> = servers
        .iter()
        .filter_map(NameServer::query_addr)
        .map(|a| a.to_string())
        .collect();
    assert_eq!(
        addrs,
        vec!["192.0.2.5:53".to_owned(), "10.0.0.7:53".to_owned()]
    );
    assert_eq!(servers.len(), 3);
}

#[tokio::test]
async fn a_wait_over_servers_that_cannot_be_asked_runs_to_its_timeout_and_says_why() {
    // ns1 at loopback (refused), ns2 without an IPv4 address (NODATA), dangling without any
    // record (NXDOMAIN). No query goes to a name server: none can be asked.
    let resolver = DnsMock::start(Role::Recursive).await;
    for ns in ["ns1.example.net", "ns2.example.net", "dangling.example.net"] {
        resolver.add(ZONE, TYPE_NS, 300, Data::name(ns));
    }
    resolver.add("ns1.example.net", TYPE_A, 300, Data::a([127, 0, 0, 1]));
    resolver.add(
        "ns2.example.net",
        TYPE_AAAA,
        300,
        Data::aaaa("2001:db8::53".parse().unwrap()),
    );
    let inspector = resolver_inspector(&[resolver.addr()]);
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let started = Instant::now();
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &options,
        )
        .await;
    let elapsed = started.elapsed();
    let Err(InspectorError::Timeout { report, .. }) = result else {
        panic!("expected a timeout, got {result:?}");
    };
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert_eq!(report.rounds, 2);
    let servers: Vec<NameServer> = report.servers.iter().map(|s| s.server.clone()).collect();
    let loopback = NotAsked::AddressRefused(AddressRefusal::Loopback);
    assert_eq!(
        rows(&servers),
        vec![
            row("dangling.example.net.", None, Some(NotAsked::NoAddress)),
            row("ns1.example.net.", Some("127.0.0.1:53"), Some(loopback)),
            row("ns2.example.net.", None, Some(NotAsked::NoAddress)),
        ]
    );
    for server in &report.servers {
        assert!(!server.satisfied);
        assert_eq!(server.first_satisfied_after, None);
        assert_eq!(
            server.answers,
            vec![Answer::NotAsked(server.server.not_asked.unwrap())]
        );
    }
    // The resolver saw discovery only, once (cached for the second round).
    assert_eq!(resolver.count(ZONE, TYPE_NS), 1);
    assert_eq!(resolver.count(CHALLENGE, TYPE_TXT), 0);
}

/// A resolver for a zone whose name servers all cannot be asked: ns1 at loopback (refused by
/// the address policy), ns2 with an IPv6 address only (no address in the default IPv4 family).
async fn unaskable_delegation() -> DnsMock {
    let resolver = DnsMock::start(Role::Recursive).await;
    for ns in ["ns1.example.net", "ns2.example.net"] {
        resolver.add(ZONE, TYPE_NS, 300, Data::name(ns));
    }
    resolver.add("ns1.example.net", TYPE_A, 300, Data::a([127, 0, 0, 1]));
    resolver.add(
        "ns2.example.net",
        TYPE_AAAA,
        300,
        Data::aaaa("2001:db8::53".parse().unwrap()),
    );
    resolver
}

#[tokio::test]
async fn ignoring_unaskable_servers_never_satisfies_a_zone_none_of_whose_servers_can_be_asked() {
    let resolver = unaskable_delegation().await;
    let inspector = resolver_inspector(&[resolver.addr()]);
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    options.ignore_unaskable_name_servers = true;
    // Exact-empty would hold for an answer of NODATA; no server is asked at all.
    let started = Instant::now();
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &options,
        )
        .await;
    let elapsed = started.elapsed();
    let Err(InspectorError::Timeout { report, .. }) = result else {
        panic!("expected a timeout, got {result:?}");
    };
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert_eq!(report.rounds, 2);
    assert_eq!(report.unaskable_ignored, 2);
    let servers: Vec<NameServer> = report.servers.iter().map(|s| s.server.clone()).collect();
    let loopback = NotAsked::AddressRefused(AddressRefusal::Loopback);
    assert_eq!(
        rows(&servers),
        vec![
            row("ns1.example.net.", Some("127.0.0.1:53"), Some(loopback)),
            row("ns2.example.net.", None, Some(NotAsked::NoAddress)),
        ]
    );
    for server in &report.servers {
        assert!(!server.satisfied);
        assert_eq!(
            server.answers,
            vec![Answer::NotAsked(server.server.not_asked.unwrap())]
        );
    }
    assert_eq!(resolver.count(CHALLENGE, TYPE_TXT), 0);
}

#[tokio::test]
async fn by_default_unaskable_servers_are_waited_for_and_nothing_is_counted_ignored() {
    let resolver = unaskable_delegation().await;
    let inspector = resolver_inspector(&[resolver.addr()]);
    let mut options = WaitOptions::new(Duration::ZERO);
    assert!(!options.ignore_unaskable_name_servers);
    options.interval = WaitOptions::MIN_INTERVAL;
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &options,
        )
        .await;
    let Err(InspectorError::Timeout { report, .. }) = result else {
        panic!("expected a timeout, got {result:?}");
    };
    assert_eq!(report.rounds, 1);
    assert_eq!(report.unaskable_ignored, 0);
    assert_eq!(report.servers.len(), 2);
}

#[tokio::test]
async fn ignoring_unaskable_servers_does_not_change_a_static_list() {
    // Every entry of a static list is asked: a server that does not answer still blocks.
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let silent = silent_socket().await;
    let inspector = Inspector::new(static_config(
        &[mock.addr(), silent.local_addr().unwrap()],
        Duration::from_millis(300),
    ))
    .unwrap();
    let mut options = WaitOptions::new(Duration::ZERO);
    options.ignore_unaskable_name_servers = true;
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Present(vec![txt("v")]),
            )],
            &options,
        )
        .await;
    let Err(InspectorError::Timeout { report, .. }) = result else {
        panic!("expected a timeout, got {result:?}");
    };
    assert_eq!(report.unaskable_ignored, 0);
    let rows: Vec<(bool, Answer)> = report
        .servers
        .iter()
        .map(|s| (s.satisfied, s.answers[0].clone()))
        .collect();
    assert!(rows[0].0, "{rows:?}");
    assert_eq!(rows[1], (false, Answer::Timeout));

    // With the silent server gone the same options are satisfied, nothing left out.
    let inspector = static_inspector(&[mock.addr()]);
    let report = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Present(vec![txt("v")]),
            )],
            &options,
        )
        .await
        .unwrap();
    assert_eq!(report.unaskable_ignored, 0);
}

#[tokio::test]
async fn discovery_moves_on_to_the_next_resolver_and_is_bounded_in_time() {
    let silent = silent_socket().await;
    // One address per NS name.
    let good = delegation_resolver(&[[192, 0, 2, 1], [198, 51, 100, 2]]).await;
    let inspector = resolver_inspector(&[silent.local_addr().unwrap(), good.addr()]);
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(servers.len(), 2);

    // Three distinct silent resolvers: a resolver may be listed only once.
    let silent2 = silent_socket().await;
    let silent3 = silent_socket().await;
    let mut config = resolver_config(&[
        silent.local_addr().unwrap(),
        silent2.local_addr().unwrap(),
        silent3.local_addr().unwrap(),
    ]);
    config.query_timeout = Duration::from_millis(300);
    config.discovery_timeout = Duration::from_millis(500);
    let inspector = Inspector::new(config).unwrap();
    let started = Instant::now();
    let err = inspector.name_servers(&name(ZONE)).await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(&err, InspectorError::NoNameServers { detail, .. } if detail.contains("timeout")),
        "{err:?}"
    );
    assert!(elapsed >= Duration::from_millis(500), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
}

#[tokio::test]
async fn too_many_ns_names_is_an_error() {
    let resolver = DnsMock::start(Role::Recursive).await;
    for i in 0..17 {
        resolver.add(
            ZONE,
            TYPE_NS,
            300,
            Data::name(&format!("ns{i}.example.net")),
        );
    }
    let inspector = resolver_inspector(&[resolver.addr()]);
    let err = inspector.name_servers(&name(ZONE)).await.unwrap_err();
    assert!(matches!(
        err,
        InspectorError::TooManyNameServers { count: 17, .. }
    ));
    assert_eq!(resolver.count("ns0.example.net", TYPE_A), 0);
}

#[test]
fn the_inspector_and_its_futures_can_move_between_threads() {
    fn send_sync<T: Send + Sync>(_: &T) {}
    fn send<T: Send>(_: T) {}
    let inspector = static_inspector(&["127.0.0.1:53".parse().unwrap()]);
    send_sync(&inspector);
    let zone = name(ZONE);
    let q = question(CHALLENGE, RecordType::TXT);
    let expectations = [Expectation::new(q.clone(), Condition::Exact(Vec::new()))];
    let options = WaitOptions::new(Duration::ZERO);
    // Built, never polled: no query is sent.
    send(inspector.wait(&zone, &expectations, &options));
    send(inspector.observe(&zone, std::slice::from_ref(&q)));
    send(inspector.name_servers(&zone));
    send(inspector.query_server("127.0.0.1:53".parse().unwrap(), &q));
    send(inspector.query_recursive(&q));
    send(inspector.cname(&zone));
    // The same holds for discovery from the root, which the future of every discovery can
    // run, and for the calls that are pinned to a list or share a deadline.
    let from_root = Inspector::new(root_config(ROOT_SERVERS)).unwrap();
    send(from_root.discover(&zone));
    send(from_root.name_servers(&zone));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pinned = runtime.block_on(inspector.discover(&zone)).unwrap();
    send(inspector.observe_at(&pinned, std::slice::from_ref(&q)));
    send(inspector.wait_at(&pinned, &expectations, &options));
    let _clock = runtime.enter();
    let check = inspector.within(Duration::from_secs(1));
    send_sync(&check);
    send(check.discover(&zone));
    send(check.name_servers(&zone));
    send(check.observe(&zone, std::slice::from_ref(&q)));
    send(check.observe_at(&pinned, std::slice::from_ref(&q)));
    send(check.query_server("127.0.0.1:53".parse().unwrap(), &q));
    send(check.query_recursive(&q));
    send(check.cname(&zone));
    // The calls that find the zone of a name, follow a chain, and wait under the deadline.
    send(inspector.discover_zone_of(&zone));
    send(from_root.discover_zone_of(&zone));
    send(inspector.resolve(&q));
    send(from_root.resolve(&q));
    send(check.discover_zone_of(&zone));
    send(inspector.discover_zone_for(&q));
    send(check.discover_zone_for(&q));
    send(check.resolve(&q));
    send(check.wait(&zone, &expectations, &options));
    send(check.wait_at(&pinned, &expectations, &options));
}

#[test]
fn invalid_configurations_are_refused() {
    let server = NameServer::new(None, "127.0.0.1:53".parse().unwrap());
    let refused = |config: InspectorConfig| {
        matches!(Inspector::new(config), Err(InspectorError::Config { .. }))
    };
    let mut c = InspectorConfig::default();
    c.query_timeout = Duration::ZERO;
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.discovery_timeout = Duration::ZERO;
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.max_servers = 0;
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.resolvers.clear();
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.resolvers = vec!["127.0.0.1:53".parse().unwrap(); 17];
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.resolvers = vec![
        "127.0.0.1:53".parse().unwrap(),
        "127.0.0.1:53".parse().unwrap(),
    ];
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.discovery = NsDiscovery::Static(Vec::new());
    assert!(refused(c));
    let mut c = InspectorConfig::default();
    c.max_servers = 1;
    c.discovery = NsDiscovery::Static(vec![server.clone(), server.clone()]);
    assert!(refused(c));
    // A static list names servers to ask.
    let mut unasked = server.clone();
    unasked.not_asked = Some(NotAsked::NoAddress);
    let mut c = InspectorConfig::default();
    c.discovery = NsDiscovery::Static(vec![server.clone(), unasked]);
    assert!(refused(c));
    let mut no_address = server.clone();
    no_address.addr = None;
    let mut c = InspectorConfig::default();
    c.discovery = NsDiscovery::Static(vec![no_address]);
    assert!(refused(c));
    // An address no query can be sent to, as a resolver and in a static list.
    for (addr, why) in [
        ("192.0.2.1:0", "has port 0"),
        ("0.0.0.0:53", "is the unspecified address"),
        ("[::]:53", "is the unspecified address"),
        ("224.0.0.251:5353", "is a multicast address"),
        ("[ff02::fb]:5353", "is a multicast address"),
    ] {
        let addr: SocketAddr = addr.parse().unwrap();
        let mut c = InspectorConfig::default();
        c.resolvers = vec!["192.0.2.53:53".parse().unwrap(), addr];
        let Err(InspectorError::Config { detail, .. }) = Inspector::new(c) else {
            panic!("resolver {addr} was accepted");
        };
        assert_eq!(detail, format!("resolver {addr} {why}"));
        let mut c = InspectorConfig::default();
        c.discovery = NsDiscovery::Static(vec![server.clone(), NameServer::new(None, addr)]);
        let Err(InspectorError::Config { detail, .. }) = Inspector::new(c) else {
            panic!("static name server {addr} was accepted");
        };
        assert_eq!(detail, format!("static name server {addr} {why}"));
    }
    // Loopback and private addresses stay the application's choice.
    for addr in [
        "127.0.0.1:5353",
        "[::1]:53",
        "10.0.0.53:53",
        "[fd00::53]:53",
    ] {
        let addr: SocketAddr = addr.parse().unwrap();
        let mut c = InspectorConfig::default();
        c.resolvers = vec![addr];
        c.discovery = NsDiscovery::Static(vec![NameServer::new(None, addr)]);
        assert!(Inspector::new(c).is_ok(), "{addr}");
    }
    let mut c = InspectorConfig::default();
    c.resolvers.clear();
    c.discovery = NsDiscovery::Static(vec![server]);
    assert!(Inspector::new(c).is_ok());
    assert!(Inspector::new(InspectorConfig::default()).is_ok());
}

/// What an application writes against the inspector's types: constructors for what it builds,
/// patterns that end in `..` for what it reads, and `is_retryable` instead of a list of variants.
#[tokio::test]
async fn the_public_types_are_built_by_constructors_and_read_with_open_patterns() {
    let question = Question::new(name(CHALLENGE), RecordType::TXT);
    assert_eq!(question.name, name(CHALLENGE));
    assert_eq!(question.rtype, RecordType::TXT);
    let expectation = Expectation::new(question.clone(), Condition::Present(vec![txt("v")]));
    assert_eq!(expectation.question, question);
    assert_eq!(expectation.condition, Condition::Present(vec![txt("v")]));

    // An answer built for a test double is in the form the inspector reports.
    let ttl = zonewright::Ttl::from_secs(60).unwrap();
    let built = Answer::records(ttl, vec![txt("b"), txt("a"), txt("b")]);
    let Answer::Records {
        ttl: seen, records, ..
    } = &built
    else {
        panic!("expected records");
    };
    assert_eq!(*seen, ttl);
    assert_eq!(records, &vec![txt("a"), txt("b")]);

    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"a"]));
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"b"]));
    let inspector = static_inspector(&[mock.addr()]);
    assert_eq!(inspector.query_server(mock.addr(), &question).await, built);

    // Each variant read the way an application reads it, and the retry rule of each.
    let mut config = InspectorConfig::default();
    config.max_servers = 0;
    let err = Inspector::new(config).unwrap_err();
    assert!(
        matches!(&err, InspectorError::Config { detail, .. } if detail.contains("max_servers"))
    );
    assert!(!err.is_retryable());

    let err = inspector.observe(&name(ZONE), &[]).await.unwrap_err();
    assert!(matches!(&err, InspectorError::InvalidInput { detail, .. } if !detail.is_empty()));
    assert!(!err.is_retryable());

    let mut options = WaitOptions::new(Duration::ZERO);
    options.interval = Duration::from_secs(1);
    let err = inspector
        .wait(&name(ZONE), &[expectation], &options)
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("expected a timeout, got {err:?}");
    };
    assert_eq!(report.rounds, 1);
    assert!(err.is_retryable(), "the server was asked and is behind");

    let resolver = DnsMock::start(Role::Recursive).await;
    let discovering = resolver_inspector(&[resolver.addr()]);
    let err = discovering.name_servers(&name(ZONE)).await.unwrap_err();
    assert!(matches!(
        &err,
        InspectorError::NoNameServers { zone, detail, .. }
            if *zone == name(ZONE) && !detail.is_empty()
    ));
    assert!(err.is_retryable());

    for index in 1..=17u8 {
        resolver.add(
            ZONE,
            TYPE_NS,
            300,
            Data::name(&format!("ns{index}.example.net")),
        );
    }
    let err = discovering.name_servers(&name(ZONE)).await.unwrap_err();
    assert!(matches!(
        &err,
        InspectorError::TooManyNameServers { zone, count: 17, .. } if *zone == name(ZONE)
    ));
    assert!(!err.is_retryable());
}

// ---------------------------------------------------------------------------------------------
// Waiting

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    AllAgree,
    OneLagging,
    OneUnreachable,
    OneLame,
}

/// What the servers hold when they are in step, what a lagging server holds at first, and the
/// condition to wait for.
struct Case {
    in_step: Vec<&'static [u8]>,
    lagging: Vec<&'static [u8]>,
    condition: Condition,
}

fn set_txt(mock: &DnsMock, values: &[&[u8]]) {
    mock.set(
        CHALLENGE,
        TYPE_TXT,
        60,
        values.iter().map(|v| Data::txt(&[v])).collect(),
    );
}

async fn run(case: &Case, scenario: Scenario) -> (Result<Report, InspectorError>, Vec<SocketAddr>) {
    let mocks = [
        authoritative().await,
        authoritative().await,
        authoritative().await,
    ];
    for mock in &mocks {
        set_txt(mock, &case.in_step);
    }
    let silent = silent_socket().await;
    let mut servers: Vec<SocketAddr> = mocks.iter().map(DnsMock::addr).collect();
    match scenario {
        Scenario::AllAgree => {}
        Scenario::OneLagging => set_txt(&mocks[2], &case.lagging),
        Scenario::OneUnreachable => servers[2] = silent.local_addr().unwrap(),
        Scenario::OneLame => mocks[2].push(Fault::new(Action::NotAuthoritative).always()),
    }
    let inspector = Inspector::new(static_config(&servers, Duration::from_millis(250))).unwrap();
    let expectations = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        case.condition.clone(),
    )];
    // The shortest interval without jitter: the second round starts 1 s after the first, and
    // no third round fits.
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let zone = name(ZONE);
    let wait = inspector.wait(&zone, &expectations, &options);
    let catch_up = async {
        if scenario == Scenario::OneLagging {
            tokio::time::sleep(Duration::from_millis(200)).await;
            set_txt(&mocks[2], &case.in_step);
        }
    };
    let (result, ()) = tokio::join!(wait, catch_up);
    (result, servers)
}

async fn check(case: Case) {
    let (result, servers) = run(&case, Scenario::AllAgree).await;
    let report = result.unwrap();
    assert!(report.servers.iter().all(|s| s.satisfied));
    assert_eq!(report.rounds, 1);
    let addrs: Vec<SocketAddr> = report
        .servers
        .iter()
        .map(|s| s.server.query_addr().unwrap())
        .collect();
    assert_eq!(addrs, servers);
    assert!(
        report
            .servers
            .iter()
            .all(|s| s.first_satisfied_after.is_some() && s.answers.len() == 1)
    );

    let (result, _) = run(&case, Scenario::OneLagging).await;
    let report = result.unwrap();
    assert!(report.rounds > 1);
    let first = report.servers[0].first_satisfied_after.unwrap();
    let lagging = report.servers[2].first_satisfied_after.unwrap();
    assert!(lagging >= Duration::from_millis(200), "{lagging:?}");
    assert!(first < lagging);

    for (scenario, expected) in [
        (Scenario::OneUnreachable, Answer::Timeout),
        (Scenario::OneLame, Answer::NotAuthoritative),
    ] {
        let (result, _) = run(&case, scenario).await;
        let Err(InspectorError::Timeout { report, .. }) = result else {
            panic!("{scenario:?}: expected a timeout, got {result:?}");
        };
        assert!(report.servers[0].satisfied && report.servers[1].satisfied);
        assert!(!report.servers[2].satisfied);
        assert_eq!(report.servers[2].answers, vec![expected], "{scenario:?}");
        assert_eq!(report.servers[2].first_satisfied_after, None);
        assert_eq!(report.rounds, 2, "{scenario:?}");
        assert!(report.elapsed >= Duration::from_secs(1));
    }
}

#[tokio::test]
async fn present_with_agreeing_lagging_unreachable_and_lame_servers() {
    check(Case {
        in_step: vec![b"token", b"someone-else"],
        lagging: vec![b"someone-else"],
        condition: Condition::Present(vec![txt("token")]),
    })
    .await;
}

#[tokio::test]
async fn exact_with_agreeing_lagging_unreachable_and_lame_servers() {
    check(Case {
        in_step: vec![b"a", b"b"],
        lagging: vec![b"a", b"b", b"stale"],
        condition: Condition::Exact(vec![txt("b"), txt("a")]),
    })
    .await;
}

#[tokio::test]
async fn exact_empty_with_agreeing_lagging_unreachable_and_lame_servers() {
    check(Case {
        in_step: Vec::new(),
        lagging: vec![b"stale"],
        condition: Condition::Exact(Vec::new()),
    })
    .await;
}

#[tokio::test]
async fn absent_with_agreeing_lagging_unreachable_and_lame_servers() {
    check(Case {
        in_step: vec![b"other"],
        lagging: vec![b"token", b"other"],
        condition: Condition::Absent(vec![txt("token")]),
    })
    .await;
}

#[tokio::test]
async fn the_total_wait_is_bounded_by_timeout_plus_one_query() {
    let silent = silent_socket().await;
    let inspector = Inspector::new(static_config(
        &[silent.local_addr().unwrap()],
        Duration::from_millis(200),
    ))
    .unwrap();
    let expectations = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("v")]),
    )];
    // Rounds of 200 ms (the query timeout) 1 s apart: the second starts at about 1.2 s, ends
    // at about 1.4 s, and then less than one pause is left.
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let started = Instant::now();
    let err = inspector
        .wait(&name(ZONE), &expectations, &options)
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    let InspectorError::Timeout { report, .. } = err else {
        panic!("expected a timeout");
    };
    assert!(elapsed >= Duration::from_millis(1400), "{elapsed:?}");
    // A third round would start at about 2.4 s; the bound sits between that and the expected
    // end at about 1.4 s, leaving the margin for a loaded machine. `rounds` is the exact check.
    assert!(elapsed < Duration::from_millis(2300), "{elapsed:?}");
    assert_eq!(report.rounds, 2);
    assert_eq!(report.servers[0].answers, vec![Answer::Timeout]);
}

#[tokio::test]
async fn a_round_asks_all_servers_and_questions_concurrently() {
    let mocks = [
        authoritative().await,
        authoritative().await,
        authoritative().await,
        authoritative().await,
    ];
    for mock in &mocks {
        mock.set_delay(Some(Duration::from_millis(300)));
        mock.add(&format!("a.{ZONE}"), TYPE_A, 60, Data::a([192, 0, 2, 1]));
    }
    let servers: Vec<SocketAddr> = mocks.iter().map(DnsMock::addr).collect();
    let inspector = Inspector::new(static_config(&servers, Duration::from_secs(2))).unwrap();
    let questions = [
        question(&format!("a.{ZONE}"), RecordType::A),
        question(&format!("a.{ZONE}"), RecordType::AAAA),
        question(&format!("b.{ZONE}"), RecordType::TXT),
    ];
    let started = Instant::now();
    let observed = inspector.observe(&name(ZONE), &questions).await.unwrap();
    let elapsed = started.elapsed();
    // Sequentially this would take 12 x 300 ms; the bound is far from both that and the 300 ms
    // of a concurrent round, so that a loaded machine does not fail it.
    assert!(elapsed < Duration::from_millis(3000), "{elapsed:?}");
    assert_eq!(observed.len(), 4);
    for (server, answers) in &observed {
        assert!(servers.contains(&server.addr.unwrap()));
        assert_eq!(answers.len(), 3);
        assert_eq!(records(&answers[0]), &[parse(RecordType::A, "192.0.2.1")]);
        assert_eq!(answers[1], Answer::NoData);
        assert_eq!(answers[2], Answer::NxDomain);
    }
    for mock in &mocks {
        assert_eq!(mock.log().len(), 3);
    }
}

#[tokio::test]
async fn dropping_a_wait_stops_its_queries() {
    let mock = authoritative().await;
    let inspector =
        Inspector::new(static_config(&[mock.addr()], Duration::from_millis(200))).unwrap();
    let expectations = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("never")]),
    )];
    let mut options = WaitOptions::new(Duration::from_secs(60));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let zone = name(ZONE);
    let wait = inspector.wait(&zone, &expectations, &options);
    // Rounds at 0 and 1 s; dropped at 1.2 s, before the third.
    assert!(
        tokio::time::timeout(Duration::from_millis(1200), wait)
            .await
            .is_err()
    );
    // A UDP query sent just before the drop may reach the mock's log only after the drop, the
    // more so on a loaded machine, so the count is taken once the log has been quiet for
    // 100 ms; then the test waits longer than an interval, in which a wait that kept running
    // would have asked again.
    let asked = settled_log_len(&mock).await;
    assert!(asked >= 2);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        mock.log().len(),
        asked,
        "nothing keeps asking after the drop"
    );
}

/// The length of `mock`'s query log once it has not grown for 100 ms; panics when it is still
/// growing after 10 s (queries that never stop).
async fn settled_log_len(mock: &DnsMock) -> usize {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut last = mock.log().len();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = mock.log().len();
        if now == last {
            return now;
        }
        assert!(
            Instant::now() < deadline,
            "nothing keeps asking after the drop"
        );
        last = now;
    }
}

// ---------------------------------------------------------------------------------------------
// CNAME lookup by quorum

#[tokio::test]
async fn cname_lookup_by_quorum_over_resolvers() {
    let r1 = DnsMock::start(Role::Recursive).await;
    let r2 = DnsMock::start(Role::Recursive).await;
    let r3 = DnsMock::start(Role::Recursive).await;
    for r in [&r1, &r2, &r3] {
        r.add(
            CHALLENGE,
            TYPE_CNAME,
            60,
            Data::name("challenges.example.net"),
        );
        r.add(
            "challenges.example.net",
            TYPE_CNAME,
            60,
            Data::name("final.example.org"),
        );
    }
    let inspector = resolver_inspector(&[r1.addr(), r2.addr(), r3.addr()]);
    // Every resolver is asked at once, and the first two in the configuration, which agree,
    // decide: the third is not waited for. Three lookups that waited for it would take three
    // query timeouts of 500 ms.
    r3.set_silent(true);
    let started = Instant::now();
    let chain = follow_cname(&inspector, &name(CHALLENGE), 8).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(chain.effective(), &name("final.example.org"));
    assert_eq!(chain.links.len(), 2);
    // Just under the three query timeouts, to leave a loaded machine all the room there is.
    assert!(elapsed < Duration::from_millis(1400), "{elapsed:?}");
    assert!(settled_log_len(&r3).await >= 1, "the third was asked too");
    r3.set_silent(false);

    // One resolver with another answer: an error at once, not a majority.
    r2.set(
        CHALLENGE,
        TYPE_CNAME,
        60,
        vec![Data::name("attacker.example")],
    );
    let err = follow_cname(&inspector, &name(CHALLENGE), 8)
        .await
        .unwrap_err();
    assert!(matches!(err, CnameError::Lookup { .. }));
    assert!(err.is_retryable());

    // A silent resolver is skipped.
    r2.set_silent(true);
    let target = inspector.cname(&name(CHALLENGE)).await.unwrap();
    assert_eq!(target, Some(name("challenges.example.net")));
}

/// Resolvers that do not answer are waited for together, not one after another: two of them in
/// front of two that agree cost one query timeout.
#[tokio::test]
async fn silent_resolvers_ahead_of_the_quorum_cost_one_query_timeout() {
    let silent = [silent_socket().await, silent_socket().await];
    let r3 = DnsMock::start(Role::Recursive).await;
    let r4 = DnsMock::start(Role::Recursive).await;
    for r in [&r3, &r4] {
        r.add(
            CHALLENGE,
            TYPE_CNAME,
            60,
            Data::name("challenges.example.net"),
        );
    }
    let mut config = resolver_config(&[
        silent[0].local_addr().unwrap(),
        silent[1].local_addr().unwrap(),
        r3.addr(),
        r4.addr(),
    ]);
    // A long timeout, so that one timeout and two are a second apart on a loaded machine too.
    config.query_timeout = Duration::from_millis(1000);
    let inspector = Inspector::new(config).unwrap();
    let started = Instant::now();
    let target = inspector.cname(&name(CHALLENGE)).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(target, Some(name("challenges.example.net")));
    assert!(
        elapsed >= Duration::from_millis(1000) && elapsed < Duration::from_millis(1900),
        "{elapsed:?}"
    );
}

/// Three resolvers that answer the same CNAME for the challenge name.
async fn agreeing_resolvers() -> [DnsMock; 3] {
    let resolvers = [
        DnsMock::start(Role::Recursive).await,
        DnsMock::start(Role::Recursive).await,
        DnsMock::start(Role::Recursive).await,
    ];
    for resolver in &resolvers {
        resolver.add(
            CHALLENGE,
            TYPE_CNAME,
            60,
            Data::name("challenges.example.net"),
        );
    }
    resolvers
}

/// An answer to the CNAME question that arrives and cannot be read ends the lookup with an
/// error that names its resolver; the two resolvers that agree do not outvote it (design
/// section 8.7). Such an answer is a message that does not decode, a UDP answer larger than
/// the inspector reads, or a CNAME record of the name whose data is not a name.
///
/// The third case takes the path of the first today: the DNS library refuses a whole message
/// that holds a CNAME record with malformed data, so the transport reports "the answer could
/// not be decoded" before any record is classified. The case is kept for what an application
/// sees, a malformed CNAME ending the lookup, whichever layer finds it. The classification of a
/// record with malformed data, which the transport does not reach for a CNAME, is covered by
/// the unit tests of `inspector::answer` and `inspector::cname`.
#[tokio::test]
async fn an_unreadable_cname_answer_from_one_resolver_ends_the_lookup() {
    let [r1, r2, r3] = agreeing_resolvers().await;
    let inspector = resolver_inspector(&[r1.addr(), r2.addr(), r3.addr()]);
    let target = Some(name("challenges.example.net"));
    let broken_data = zonewright_mock::dns::Record::new(
        CHALLENGE,
        TYPE_CNAME,
        60,
        // A label of nine octets in a field of four.
        Data::Raw(vec![9, b'a', b'b', b'c']),
    );
    let unreadable = [
        ("a message that does not decode", Action::Malformed),
        ("an oversized UDP answer", Action::Oversized),
        (
            "a CNAME record with broken data (refused as a whole message)",
            Action::Extra(vec![broken_data]),
        ),
    ];
    for (what, action) in unreadable {
        // From the first resolver, and from the second behind one vote: counted both times.
        for bad in [&r1, &r2] {
            bad.push(Fault::new(action.clone()).name(CHALLENGE));
            let err = inspector.cname(&name(CHALLENGE)).await.unwrap_err();
            assert_eq!(
                err.detail(),
                format!("{} returned an answer that could not be read", bad.addr()),
                "{what}"
            );
            // The same resolvers without the fault agree.
            assert_eq!(
                inspector.cname(&name(CHALLENGE)).await.unwrap(),
                target,
                "{what}"
            );
        }
    }

    // The error reaches the caller of `follow_cname` as a failed lookup, which can be repeated.
    r1.push(Fault::new(Action::Malformed).name(CHALLENGE));
    let err = follow_cname(&inspector, &name(CHALLENGE), 8)
        .await
        .unwrap_err();
    assert!(matches!(err, CnameError::Lookup { .. }), "{err:?}");
    assert!(err.is_retryable());

    // Behind a complete quorum the answer is not looked at.
    r3.push(Fault::new(Action::Malformed).name(CHALLENGE));
    assert_eq!(inspector.cname(&name(CHALLENGE)).await.unwrap(), target);
}

/// What is no vote and no error: a resolver that sends nothing in time, that answers with a
/// response code which refuses or fails the question, or whose answer over TCP is truncated or
/// belongs to another question. The lookup passes it over and the two others decide.
#[tokio::test]
async fn a_resolver_without_an_answer_is_passed_over_by_the_cname_lookup() {
    let [r1, r2, r3] = agreeing_resolvers().await;
    let inspector = resolver_inspector(&[r1.addr(), r2.addr(), r3.addr()]);
    let target = Some(name("challenges.example.net"));

    // A timeout: the first resolver is waited for, one query timeout of 500 ms, and passed over.
    r1.set_silent(true);
    let started = Instant::now();
    assert_eq!(inspector.cname(&name(CHALLENGE)).await.unwrap(), target);
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(500) && elapsed < Duration::from_millis(1000),
        "{elapsed:?}"
    );
    r1.set_silent(false);

    // A response code.
    for rcode in [SERVFAIL, REFUSED, NOTIMP] {
        r1.push(Fault::new(Action::Rcode(rcode)).name(CHALLENGE));
        assert_eq!(
            inspector.cname(&name(CHALLENGE)).await.unwrap(),
            target,
            "response code {rcode}"
        );
    }

    // A truncated UDP answer is asked again over TCP, and the answer there is not accepted:
    // truncated as well, or for another question.
    let not_accepted = [
        Action::Altered {
            change: Change::Truncated,
            then_answer: false,
        },
        Action::WrongQuestion { then_answer: false },
    ];
    for over_tcp in not_accepted {
        r1.clear_log();
        r1.push(
            Fault::new(Action::Truncate)
                .name(CHALLENGE)
                .proto(Proto::Udp),
        );
        r1.push(
            Fault::new(over_tcp.clone())
                .name(CHALLENGE)
                .proto(Proto::Tcp),
        );
        assert_eq!(
            inspector.cname(&name(CHALLENGE)).await.unwrap(),
            target,
            "{over_tcp:?}"
        );
        let protos: Vec<Proto> = r1.log().iter().map(|query| query.proto).collect();
        assert_eq!(protos, [Proto::Udp, Proto::Tcp], "{over_tcp:?}");
    }
}

#[tokio::test]
async fn cname_chain_cap_and_loops_over_the_inspector() {
    let r1 = DnsMock::start(Role::Recursive).await;
    let r2 = DnsMock::start(Role::Recursive).await;
    for r in [&r1, &r2] {
        for i in 0..9 {
            r.add(
                &format!("c{i}.example.test"),
                TYPE_CNAME,
                60,
                Data::name(&format!("c{}.example.test", i + 1)),
            );
        }
        r.add(
            "x.example.test",
            TYPE_CNAME,
            60,
            Data::name("y.example.test"),
        );
        r.add(
            "y.example.test",
            TYPE_CNAME,
            60,
            Data::name("x.example.test"),
        );
    }
    let inspector = resolver_inspector(&[r1.addr(), r2.addr()]);
    let err = follow_cname(&inspector, &name("c0.example.test"), 8)
        .await
        .unwrap_err();
    assert!(matches!(err, CnameError::TooLong { max: 8, .. }));
    let chain = follow_cname(&inspector, &name("c1.example.test"), 8)
        .await
        .unwrap();
    assert_eq!(chain.links.len(), 8);
    let err = follow_cname(&inspector, &name("x.example.test"), 8)
        .await
        .unwrap_err();
    assert!(matches!(err, CnameError::Loop { .. }));
}

// ---------------------------------------------------------------------------------------------
// Tracing

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The capture behind the process-wide subscriber, installed once. A scoped subscriber is not
/// used: while other test threads register call sites concurrently, its interest can be cached
/// as "never" for a call site, and the event is then lost to it.
fn capture() -> &'static Capture {
    static CAPTURE: std::sync::OnceLock<Capture> = std::sync::OnceLock::new();
    CAPTURE.get_or_init(|| {
        let capture = Capture::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        capture
    })
}

#[tokio::test]
async fn events_carry_the_server_type_kind_and_duration_but_no_values_or_names() {
    let capture = capture();
    let mock = authoritative().await;
    // Only what is written from here on; an earlier test may have used the same port.
    let offset = capture.0.lock().unwrap().len();
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"secret-token-value"]));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer), &[txt("secret-token-value")]);

    let text = String::from_utf8_lossy(&capture.0.lock().unwrap()[offset..]).into_owned();
    let server = format!("server={}", mock.addr());
    let ours: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("zonewright::inspector") && line.contains(&server))
        .collect();
    assert_eq!(ours.len(), 1, "{text}");
    let line = ours[0];
    assert!(line.contains("DEBUG"), "{line}");
    assert!(line.contains("rtype=TXT"), "{line}");
    assert!(line.contains("answer=\"records\""), "{line}");
    assert!(line.contains("duration_ms="), "{line}");
    assert!(!line.contains("secret-token-value"), "{line}");
    assert!(!line.contains("_acme-challenge"), "{line}");
    assert!(
        !text.contains("secret-token-value"),
        "no value anywhere: {text}"
    );
}

/// The lines of the capture written since `offset` by the inspector's query event for `server`.
fn query_events(capture: &Capture, offset: usize, server: SocketAddr) -> Vec<String> {
    let text = String::from_utf8_lossy(&capture.0.lock().unwrap()[offset..]).into_owned();
    let server = format!("server={server} ");
    text.lines()
        .filter(|line| {
            line.contains("zonewright::inspector")
                && line.contains("dns query")
                && line.contains(&server)
        })
        .map(str::to_owned)
        .collect()
}

/// A question that is dropped before it has an answer emits its event at the drop, with the
/// kind `canceled`: the question to the resolver a decided CNAME lookup no longer waits for,
/// and the question of a call the application drops. Without it the query the server received
/// had no event at all.
#[tokio::test]
async fn a_dropped_question_emits_its_event_with_the_kind_canceled() {
    let capture = capture();
    let [r1, r2, r3] = agreeing_resolvers().await;
    let offset = capture.0.lock().unwrap().len();
    let inspector = resolver_inspector(&[r1.addr(), r2.addr(), r3.addr()]);

    // The first two resolvers decide; the third does not answer and is dropped.
    r3.set_silent(true);
    let target = inspector.cname(&name(CHALLENGE)).await.unwrap();
    assert_eq!(target, Some(name("challenges.example.net")));
    for answered in [&r1, &r2] {
        let lines = query_events(capture, offset, answered.addr());
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains("answer=\"records\""), "{lines:?}");
    }
    let lines = query_events(capture, offset, r3.addr());
    assert_eq!(
        lines.len(),
        1,
        "one event for the dropped question: {lines:?}"
    );
    let line = &lines[0];
    assert!(line.contains("DEBUG"), "{line}");
    assert!(line.contains("rtype=CNAME"), "{line}");
    assert!(line.contains("recursion=true"), "{line}");
    assert!(line.contains("answer=\"canceled\""), "{line}");
    assert!(line.contains("duration_ms="), "{line}");
    assert!(!line.contains("_acme-challenge"), "{line}");
    assert!(settled_log_len(&r3).await >= 1, "the third was asked");

    // A call the application drops: its own timeout, well inside the query timeout.
    let silent = silent_socket().await;
    let server = silent.local_addr().unwrap();
    let question = question(CHALLENGE, RecordType::TXT);
    let dropped = tokio::time::timeout(
        Duration::from_millis(50),
        inspector.query_server(server, &question),
    )
    .await;
    assert!(dropped.is_err(), "the call was dropped: {dropped:?}");
    let lines = query_events(capture, offset, server);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("rtype=TXT"), "{lines:?}");
    assert!(lines[0].contains("recursion=false"), "{lines:?}");
    assert!(lines[0].contains("answer=\"canceled\""), "{lines:?}");

    // A question that runs to its timeout is a timeout, not canceled, and one that is never
    // asked has no event.
    let other = silent_socket().await;
    let server = other.local_addr().unwrap();
    let never_polled = inspector.query_server(server, &question);
    drop(never_polled);
    assert!(query_events(capture, offset, server).is_empty());
    assert_eq!(
        inspector.query_server(server, &question).await,
        Answer::Timeout
    );
    let lines = query_events(capture, offset, server);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("answer=\"timeout\""), "{lines:?}");
}

// ---------------------------------------------------------------------------------------------
// Answer acceptance over the wire

#[tokio::test]
async fn answers_with_another_qr_opcode_type_or_class_are_ignored() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector =
        Inspector::new(static_config(&[mock.addr()], Duration::from_millis(300))).unwrap();
    let q = question(CHALLENGE, RecordType::TXT);
    let changes = [
        Change::NotResponse,
        Change::Opcode(2),
        Change::QuestionType(TYPE_A),
        Change::QuestionClass(3),
    ];
    for change in &changes {
        mock.push(
            Fault::new(Action::Altered {
                change: change.clone(),
                then_answer: true,
            })
            .proto(Proto::Udp),
        );
        let answer = inspector.query_server(mock.addr(), &q).await;
        assert_eq!(records(&answer), &[txt("v")], "{change:?} then the answer");
    }
    for change in &changes {
        // For both datagrams of the question.
        mock.clear_log();
        mock.push(
            Fault::new(Action::Altered {
                change: change.clone(),
                then_answer: false,
            })
            .proto(Proto::Udp)
            .times(2),
        );
        let answer = inspector.query_server(mock.addr(), &q).await;
        assert_eq!(answer, Answer::Timeout, "{change:?} alone");
        assert_eq!(mock.log().len(), 2, "{change:?} alone");
    }
}

#[tokio::test]
async fn the_question_name_is_matched_case_insensitively() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let inspector = static_inspector(&[mock.addr()]);
    let q = question(CHALLENGE, RecordType::TXT);
    for proto in [Proto::Udp, Proto::Tcp] {
        if proto == Proto::Tcp {
            mock.push(Fault::new(Action::Truncate).proto(Proto::Udp));
        }
        mock.push(
            Fault::new(Action::Altered {
                change: Change::UpperCaseQuestion,
                then_answer: false,
            })
            .proto(proto),
        );
        let answer = inspector.query_server(mock.addr(), &q).await;
        assert_eq!(records(&answer), &[txt("v")], "{proto:?}");
    }
}

#[tokio::test]
async fn a_truncated_tcp_answer_fails_the_question() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock.push(Fault::new(Action::Truncate).proto(Proto::Udp));
    mock.push(
        Fault::new(Action::Altered {
            change: Change::Truncated,
            then_answer: false,
        })
        .proto(Proto::Tcp),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert!(
        matches!(&answer, Answer::Failed(detail) if detail.contains("truncated")),
        "{answer:?}"
    );
}

#[tokio::test]
async fn a_truncated_udp_answer_that_does_not_decode_goes_to_tcp() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    // QR, AA and TC; one question announced, the message cut inside its name.
    let mut cut = vec![0, 0, 0x86, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    cut.extend_from_slice(b"\x0e_acme-chal");
    mock.push(Fault::new(Action::Raw(cut)).proto(Proto::Udp));
    let inspector = static_inspector(&[mock.addr()]);
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer), &[txt("v")]);
    let protos: Vec<Proto> = mock.log().iter().map(|q| q.proto).collect();
    assert_eq!(protos, vec![Proto::Udp, Proto::Tcp]);

    // Without the TC flag the same cut message fails the question.
    let mut cut = vec![0, 0, 0x84, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    cut.extend_from_slice(b"\x0e_acme-chal");
    mock.push(Fault::new(Action::Raw(cut)).proto(Proto::Udp));
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert!(matches!(answer, Answer::Failed(_)), "{answer:?}");
}

#[tokio::test]
async fn a_truncated_udp_answer_without_a_question_section_goes_to_tcp() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    // QR, AA and TC, NOERROR, every count zero: decodable, but without the question.
    let header = vec![0, 0, 0x86, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    mock.push(Fault::new(Action::Raw(header)).proto(Proto::Udp));
    let inspector =
        Inspector::new(static_config(&[mock.addr()], Duration::from_millis(300))).unwrap();
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    assert_eq!(records(&answer), &[txt("v")]);
    let protos: Vec<Proto> = mock.log().iter().map(|q| q.proto).collect();
    assert_eq!(protos, vec![Proto::Udp, Proto::Tcp]);
}

#[tokio::test]
async fn a_stalled_tcp_retry_is_bounded_by_the_query_timeout() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock.push(Fault::new(Action::Truncate).proto(Proto::Udp));
    mock.push(Fault::new(Action::Stall).proto(Proto::Tcp));
    let inspector =
        Inspector::new(static_config(&[mock.addr()], Duration::from_millis(300))).unwrap();
    let started = Instant::now();
    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    let elapsed = started.elapsed();
    assert_eq!(answer, Answer::Timeout);
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    let protos: Vec<Proto> = mock.log().iter().map(|q| q.proto).collect();
    assert_eq!(protos, vec![Proto::Udp, Proto::Tcp]);
}

#[tokio::test]
async fn nxdomain_with_records_of_the_asked_type_is_not_absence() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"token"]));
    mock.push(Fault::new(Action::AnswerWithRcode(NXDOMAIN)).always());
    let inspector = static_inspector(&[mock.addr()]);
    let q = question(CHALLENGE, RecordType::TXT);
    let answer = inspector.query_server(mock.addr(), &q).await;
    assert!(
        matches!(&answer, Answer::Failed(detail) if detail.contains("NXDOMAIN")),
        "{answer:?}"
    );
    for condition in [
        Condition::Absent(vec![txt("token")]),
        Condition::Exact(Vec::new()),
    ] {
        let result = inspector
            .wait(
                &name(ZONE),
                &[Expectation::new(q.clone(), condition.clone())],
                &WaitOptions::new(Duration::ZERO),
            )
            .await;
        assert!(
            matches!(result, Err(InspectorError::Timeout { .. })),
            "{condition:?}: {result:?}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Discovery never shortens the list

#[tokio::test]
async fn an_ns_name_whose_address_no_resolver_answers_fails_the_discovery_uncached() {
    let r1 = delegation_resolver(&[[192, 0, 2, 1], [198, 51, 100, 2]]).await;
    let r2 = delegation_resolver(&[[192, 0, 2, 1], [198, 51, 100, 2]]).await;
    for resolver in [&r1, &r2] {
        resolver.push(
            Fault::new(Action::Rcode(SERVFAIL))
                .name("ns2.example.net")
                .rtype(TYPE_A),
        );
    }
    let inspector = resolver_inspector(&[r1.addr(), r2.addr()]);
    let err = inspector.name_servers(&name(ZONE)).await.unwrap_err();
    assert!(
        matches!(&err, InspectorError::NoNameServers { detail, .. }
            if detail.contains("ns2.example.net.") && detail.contains("no resolver answered")),
        "{err:?}"
    );
    assert_eq!(r1.count("ns2.example.net", TYPE_A), 1);
    assert_eq!(r2.count("ns2.example.net", TYPE_A), 1);
    // A wait over the same discovery fails too: it never reports success without a server.
    for resolver in [&r1, &r2] {
        resolver.push(
            Fault::new(Action::Rcode(SERVFAIL))
                .name("ns2.example.net")
                .rtype(TYPE_A),
        );
    }
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &WaitOptions::new(Duration::ZERO),
        )
        .await;
    assert!(
        matches!(result, Err(InspectorError::NoNameServers { .. })),
        "{result:?}"
    );
    // Nothing was cached: the next call asks again and gets every server.
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(r1.count(ZONE, TYPE_NS), 3);
}

#[tokio::test]
async fn an_ns_name_without_an_address_in_the_families_is_a_row_not_asked() {
    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.net"));
    resolver.add(ZONE, TYPE_NS, 300, Data::name("v6only.example.net"));
    resolver.add("ns1.example.net", TYPE_A, 300, Data::a([192, 0, 2, 1]));
    resolver.add(
        "v6only.example.net",
        TYPE_AAAA,
        300,
        Data::aaaa("2001:db8::53".parse().unwrap()),
    );
    let inspector = resolver_inspector(&[resolver.addr()]);
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(
        rows(&servers),
        vec![
            row("ns1.example.net.", Some("192.0.2.1:53"), None),
            row("v6only.example.net.", None, Some(NotAsked::NoAddress)),
        ]
    );
    // With both families every NS name has an address.
    let mut config = resolver_config(&[resolver.addr()]);
    config.ip_families = IpFamilies::Both;
    let inspector = Inspector::new(config).unwrap();
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    let addrs: Vec<String> = servers
        .iter()
        .map(|s| s.query_addr().unwrap().to_string())
        .collect();
    assert_eq!(
        addrs,
        vec!["192.0.2.1:53".to_owned(), "[2001:db8::53]:53".to_owned()]
    );
}

#[tokio::test]
async fn an_interval_below_the_floor_is_invalid_input() {
    let mock = authoritative().await;
    let inspector = static_inspector(&[mock.addr()]);
    let mut options = WaitOptions::new(Duration::from_secs(5));
    options.interval = Duration::from_millis(50);
    let result = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &options,
        )
        .await;
    assert!(
        matches!(result, Err(InspectorError::InvalidInput { .. })),
        "{result:?}"
    );
    assert!(mock.log().is_empty());
}

#[tokio::test]
async fn duplicate_resolvers_are_a_configuration_error() {
    let resolver = DnsMock::start(Role::Recursive).await;
    let result = Inspector::new(resolver_config(&[resolver.addr(), resolver.addr()]));
    assert!(
        matches!(result, Err(InspectorError::Config { .. })),
        "{result:?}"
    );
    // The same resolver written as an IPv4-mapped IPv6 address is the same resolver: listed
    // next to its IPv4 form it would give both answers of the CNAME quorum.
    let std::net::IpAddr::V4(v4) = resolver.addr().ip() else {
        panic!("the mock listens on IPv4");
    };
    let mapped = SocketAddr::new(v4.to_ipv6_mapped().into(), resolver.addr().port());
    for resolvers in [[resolver.addr(), mapped], [mapped, resolver.addr()]] {
        let result = Inspector::new(resolver_config(&resolvers));
        assert!(
            matches!(&result, Err(InspectorError::Config { detail, .. })
                if detail.contains("more than once")),
            "{resolvers:?}: {result:?}"
        );
    }
    assert!(resolver.log().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Static servers that answer without the AA flag

/// A server for the zone that never sets AA: data at `www` (A), a SOA at the apex, and a
/// delegation of `sub`.
async fn unflagged_server() -> DnsMock {
    let mock = authoritative().await;
    mock.add(&format!("www.{ZONE}"), TYPE_A, 60, Data::a([192, 0, 2, 1]));
    mock.add(
        ZONE,
        TYPE_SOA,
        60,
        Data::Soa {
            mname: format!("ns.{ZONE}"),
            rname: format!("hostmaster.{ZONE}"),
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86400,
            minimum: 60,
        },
    );
    mock.add(
        &format!("sub.{ZONE}"),
        TYPE_NS,
        60,
        Data::name("ns.sub.example.test"),
    );
    mock.push(Fault::new(Action::NotAuthoritative).always());
    mock
}

fn unflagged_expectations() -> [Expectation; 3] {
    [
        Expectation::new(
            question(&format!("www.{ZONE}"), RecordType::A),
            Condition::Exact(vec![parse(RecordType::A, "192.0.2.1")]),
        ),
        Expectation::new(
            question(&format!("www.{ZONE}"), RecordType::TXT),
            Condition::Exact(Vec::new()),
        ),
        Expectation::new(
            question(&format!("nope.{ZONE}"), RecordType::A),
            Condition::Absent(vec![parse(RecordType::A, "192.0.2.1")]),
        ),
    ]
}

fn quick() -> WaitOptions {
    let mut options = WaitOptions::new(Duration::ZERO);
    options.jitter_percent = 0;
    options
}

#[tokio::test]
async fn by_default_a_static_server_without_aa_satisfies_nothing() {
    assert!(!InspectorConfig::default().accept_static_without_aa);
    let mock = unflagged_server().await;
    let inspector = static_inspector(&[mock.addr()]);
    let err = inspector
        .wait(&name(ZONE), &unflagged_expectations(), &quick())
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = err else {
        panic!("expected a timeout");
    };
    assert_eq!(report.servers[0].answers, vec![Answer::NotAuthoritative; 3]);
}

#[tokio::test]
async fn with_the_option_a_static_server_without_aa_is_read_by_its_content() {
    let mock = unflagged_server().await;
    let mut config = static_config(&[mock.addr()], Duration::from_millis(500));
    config.accept_static_without_aa = true;
    let inspector = Inspector::new(config).unwrap();
    let report = inspector
        .wait(&name(ZONE), &unflagged_expectations(), &quick())
        .await
        .unwrap();
    assert_eq!(report.rounds, 1);
    let answers = &report.servers[0].answers;
    assert_eq!(records(&answers[0]), &[parse(RecordType::A, "192.0.2.1")]);
    assert_eq!(answers[1], Answer::NoData);
    assert_eq!(answers[2], Answer::NxDomain);

    // A referral without AA is not absence, also with the option.
    let referral = [Expectation::new(
        question(&format!("x.sub.{ZONE}"), RecordType::A),
        Condition::Exact(Vec::new()),
    )];
    let err = inspector
        .wait(&name(ZONE), &referral, &quick())
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = err else {
        panic!("expected a timeout");
    };
    assert_eq!(report.servers[0].answers, vec![Answer::NotAuthoritative]);
    let observed = inspector
        .observe(
            &name(ZONE),
            &[question(&format!("x.sub.{ZONE}"), RecordType::A)],
        )
        .await
        .unwrap();
    assert_eq!(observed[0].1, vec![Answer::NotAuthoritative]);

    // query_server always requires AA, also for an address of the static list.
    assert_eq!(
        inspector
            .query_server(
                mock.addr(),
                &question(&format!("www.{ZONE}"), RecordType::A)
            )
            .await,
        Answer::NotAuthoritative
    );
}

// ---------------------------------------------------------------------------------------------
// The configurable question limits

#[test]
fn question_limits_are_settings_with_ceilings() {
    let defaults = InspectorConfig::default();
    assert_eq!(defaults.max_questions, 32);
    assert_eq!(defaults.max_questions_per_round, 1024);
    assert_eq!(InspectorConfig::QUESTIONS_CEILING, 256);
    assert_eq!(InspectorConfig::QUESTIONS_PER_ROUND_CEILING, 8192);
    assert_eq!(InspectorConfig::QUESTIONS_IN_FLIGHT, 128);
    let server = NameServer::new(None, "127.0.0.1:53".parse().unwrap());
    let with = |questions: usize, per_round: usize| {
        let mut c = InspectorConfig::default();
        c.discovery = NsDiscovery::Static(vec![server.clone()]);
        c.max_questions = questions;
        c.max_questions_per_round = per_round;
        c
    };
    for (questions, per_round) in [(0, 1024), (257, 8192), (32, 8193), (100, 99), (32, 0)] {
        let result = Inspector::new(with(questions, per_round));
        assert!(
            matches!(&result, Err(InspectorError::Config { .. })),
            "{questions} {per_round} {result:?}"
        );
    }
    let Err(InspectorError::Config { detail, .. }) = Inspector::new(with(257, 8192)) else {
        panic!("expected a configuration error");
    };
    assert!(detail.contains("256"), "{detail}");
    for (questions, per_round) in [(1, 1), (100, 1024), (256, 8192), (32, 32)] {
        assert!(
            Inspector::new(with(questions, per_round)).is_ok(),
            "{questions} {per_round}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// SERVFAIL retries

fn retrying(servers: &[SocketAddr], query_timeout: Duration, retries: u8) -> Inspector {
    let mut config = static_config(servers, query_timeout);
    config.servfail_retries = retries;
    Inspector::new(config).unwrap()
}

#[test]
fn servfail_retries_are_a_setting_with_a_ceiling() {
    assert_eq!(InspectorConfig::default().servfail_retries, 0);
    assert_eq!(InspectorConfig::SERVFAIL_RETRIES_CEILING, 3);
    let server: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let with = |retries: u8| {
        let mut config = static_config(&[server], Duration::from_secs(1));
        config.servfail_retries = retries;
        config
    };
    for retries in 0..=3 {
        assert!(Inspector::new(with(retries)).is_ok(), "{retries}");
    }
    let Err(InspectorError::Config { detail, .. }) = Inspector::new(with(4)) else {
        panic!("expected a configuration error");
    };
    assert!(detail.contains("servfail_retries"), "{detail}");
}

#[tokio::test]
async fn a_servfail_retry_lets_a_wait_be_satisfied_in_its_first_round() {
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let expectations = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("v")]),
    )];
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = WaitOptions::MIN_INTERVAL;
    options.jitter_percent = 0;
    let zone = name(ZONE);

    // Without the setting: the SERVFAIL is the answer of the first round, and the wait needs a
    // second one.
    mock.push(Fault::new(Action::Rcode(SERVFAIL)).name(CHALLENGE));
    let inspector = retrying(&[mock.addr()], Duration::from_millis(500), 0);
    let report = inspector
        .wait(&zone, &expectations, &options)
        .await
        .unwrap();
    assert_eq!(report.rounds, 2);
    assert_eq!(report.servers[0].servfail_retries, 0);
    assert!(report.servers[0].first_satisfied_after.unwrap() >= Duration::from_secs(1));
    assert_eq!(mock.count(CHALLENGE, TYPE_TXT), 2);

    // With one retry: asked again at once, satisfied in the first round.
    mock.clear_log();
    mock.push(Fault::new(Action::Rcode(SERVFAIL)).name(CHALLENGE));
    let inspector = retrying(&[mock.addr()], Duration::from_millis(500), 1);
    let report = inspector
        .wait(&zone, &expectations, &options)
        .await
        .unwrap();
    assert_eq!(report.rounds, 1);
    assert_eq!(report.servers[0].servfail_retries, 1);
    assert_eq!(
        report.servers[0].answers,
        vec![Answer::records(
            zonewright::Ttl::from_secs(60).unwrap(),
            vec![txt("v")]
        )]
    );
    assert!(
        report.elapsed < Duration::from_secs(1),
        "{:?}",
        report.elapsed
    );
    assert_eq!(mock.count(CHALLENGE, TYPE_TXT), 2);

    // observe takes the setting too; a server that keeps failing is asked 1 + retries times.
    mock.clear_log();
    mock.push(Fault::new(Action::Rcode(SERVFAIL)).name(CHALLENGE).always());
    let inspector = retrying(&[mock.addr()], Duration::from_millis(500), 2);
    let rows = inspector
        .observe(&zone, &[question(CHALLENGE, RecordType::TXT)])
        .await
        .unwrap();
    assert_eq!(rows[0].1, vec![Answer::ServFail]);
    assert_eq!(mock.count(CHALLENGE, TYPE_TXT), 3);
}

#[tokio::test]
async fn servfail_retries_stay_within_the_query_timeout_and_the_deadline_of_a_check() {
    let mock = authoritative().await;
    mock.push(Fault::new(Action::Rcode(SERVFAIL)).name(CHALLENGE).always());
    // Every answer takes 300 ms, less than half of every query timeout here, so no question
    // is sent a second time without EDNS.
    mock.set_delay(Some(Duration::from_millis(300)));
    let zone = name(ZONE);
    let questions = [question(CHALLENGE, RecordType::TXT)];

    // One second for the question and its three repeats: SERVFAILs at about 0.3, 0.6 and
    // 0.9 s, the last repeat cut at 1 s. Never four query timeouts.
    let inspector = retrying(&[mock.addr()], Duration::from_secs(1), 3);
    let started = Instant::now();
    let rows = inspector.observe(&zone, &questions).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(rows[0].1, vec![Answer::ServFail]);
    assert!(elapsed >= Duration::from_millis(850), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1800), "{elapsed:?}");
    assert!((3..=4).contains(&mock.count(CHALLENGE, TYPE_TXT)));

    // Under a budget shorter than the query timeout, the repeats end at the deadline.
    mock.clear_log();
    let inspector = retrying(&[mock.addr()], Duration::from_secs(5), 3);
    let budget = Duration::from_millis(700);
    let started = Instant::now();
    let check = inspector.within(budget);
    let rows = check.observe(&zone, &questions).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(rows[0].1, vec![Answer::ServFail]);
    assert!(elapsed >= Duration::from_millis(550), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    assert!((2..=3).contains(&mock.count(CHALLENGE, TYPE_TXT)));
    // Nothing is sent after the deadline.
    assert_eq!(check.remaining(), Duration::ZERO);
    let rows = check.observe(&zone, &questions).await.unwrap();
    assert_eq!(rows[0].1, vec![Answer::Timeout]);
    assert!(mock.count(CHALLENGE, TYPE_TXT) <= 3);
}

#[tokio::test]
async fn a_hundred_names_of_one_zone_in_one_call() {
    let mock = authoritative().await;
    let names: Vec<String> = (0..101).map(|i| format!("h{i}.{ZONE}")).collect();
    for name in &names {
        mock.add(name, TYPE_A, 60, Data::a([192, 0, 2, 7]));
    }
    let mut config = static_config(&[mock.addr()], Duration::from_secs(2));
    config.max_questions = 100;
    let inspector = Inspector::new(config).unwrap();
    let expectations: Vec<Expectation> = names
        .iter()
        .map(|name| {
            Expectation::new(
                question(name, RecordType::A),
                Condition::Present(vec![parse(RecordType::A, "192.0.2.7")]),
            )
        })
        .collect();

    // 101: refused, nothing sent, the limit named.
    let err = inspector
        .wait(&name(ZONE), &expectations, &quick())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InspectorError::InvalidInput { detail, .. } if detail.contains("100")),
        "{err:?}"
    );
    let questions: Vec<Question> = expectations.iter().map(|e| e.question.clone()).collect();
    assert!(matches!(
        inspector.observe(&name(ZONE), &questions).await,
        Err(InspectorError::InvalidInput { .. })
    ));
    assert!(mock.log().is_empty());

    // 100: accepted, every name asked once.
    let report = inspector
        .wait(&name(ZONE), &expectations[..100], &quick())
        .await
        .unwrap();
    assert!(report.servers[0].satisfied);
    assert_eq!(report.servers[0].answers.len(), 100);
    assert_eq!(mock.log().len(), 100);
    for name in &names[..100] {
        assert_eq!(mock.count(name, TYPE_A), 1, "{name}");
    }

    // The default limit is unchanged: 33 refused.
    let default = static_inspector(&[mock.addr()]);
    mock.clear_log();
    assert!(matches!(
        default.observe(&name(ZONE), &questions[..33]).await,
        Err(InspectorError::InvalidInput { .. })
    ));
    assert!(default.observe(&name(ZONE), &questions[..32]).await.is_ok());
    assert_eq!(mock.log().len(), 32);
}

#[tokio::test]
async fn the_round_limit_is_enforced_before_anything_is_sent() {
    let mocks = [authoritative().await, authoritative().await];
    let servers: Vec<SocketAddr> = mocks.iter().map(DnsMock::addr).collect();
    let mut config = static_config(&servers, Duration::from_secs(2));
    config.max_questions = 100;
    config.max_questions_per_round = 150;
    let inspector = Inspector::new(config).unwrap();
    let questions: Vec<Question> = (0..76)
        .map(|i| question(&format!("h{i}.{ZONE}"), RecordType::A))
        .collect();
    let err = inspector
        .observe(&name(ZONE), &questions)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InspectorError::InvalidInput { detail, .. }
            if detail.contains("152") && detail.contains("150")),
        "{err:?}"
    );
    assert!(mocks.iter().all(|mock| mock.log().is_empty()));
    let observed = inspector
        .observe(&name(ZONE), &questions[..75])
        .await
        .unwrap();
    assert_eq!(observed.len(), 2);
    assert!(mocks.iter().all(|mock| mock.log().len() == 75));
}

// ---------------------------------------------------------------------------------------------
// The record types of a zone check, reverse zones included

/// One round of `observe` over the given (owner, type) pairs; the values of each answer as text.
async fn observed(
    inspector: &Inspector,
    zone: &str,
    asked: &[(&str, RecordType)],
) -> Vec<Vec<String>> {
    let questions: Vec<Question> = asked
        .iter()
        .map(|(owner, rtype)| question(owner, *rtype))
        .collect();
    let rows = inspector.observe(&name(zone), &questions).await.unwrap();
    assert_eq!(rows.len(), 1);
    rows[0]
        .1
        .iter()
        .map(|answer| {
            records(answer)
                .iter()
                .map(|data| data.as_str().to_owned())
                .collect()
        })
        .collect()
}

/// One rrset of a test: owner, type, the served values, and each value's text.
type Served = (&'static str, RecordType, Vec<Data>, Vec<String>);

/// TXT, A, AAAA, MX, CNAME, SRV, CAA, PTR, NS and TLSA are read through `observe`, each as the
/// canonical text `RecordData::parse` gives for the same record.
#[tokio::test]
async fn the_record_types_of_a_zone_check_are_read_through_observe() {
    let mock = authoritative().await;
    let mut tlsa = vec![3, 1, 1];
    tlsa.extend_from_slice(&[0xcd; 32]);
    let served: Vec<Served> = vec![
        (
            "example.test",
            RecordType::TXT,
            vec![Data::txt(&[b"v=spf1 -all"])],
            vec!["\"v=spf1 -all\"".to_owned()],
        ),
        (
            "www.example.test",
            RecordType::A,
            vec![Data::a([192, 0, 2, 10]), Data::a([192, 0, 2, 11])],
            vec!["192.0.2.10".to_owned(), "192.0.2.11".to_owned()],
        ),
        (
            "www.example.test",
            RecordType::AAAA,
            vec![Data::aaaa("2001:db8::10".parse().unwrap())],
            vec!["2001:db8::10".to_owned()],
        ),
        (
            "example.test",
            RecordType::MX,
            vec![
                Data::Mx(10, "mx1.example.test".to_owned()),
                Data::Mx(20, "MX2.Example.Test".to_owned()),
            ],
            vec![
                "10 mx1.example.test.".to_owned(),
                "20 mx2.example.test.".to_owned(),
            ],
        ),
        (
            "alias.example.test",
            RecordType::CNAME,
            vec![Data::name("www.example.test")],
            vec!["www.example.test.".to_owned()],
        ),
        (
            "_submission._tcp.example.test",
            RecordType::SRV,
            vec![Data::Srv(0, 1, 587, "mx1.example.test".to_owned())],
            vec!["0 1 587 mx1.example.test.".to_owned()],
        ),
        (
            "example.test",
            RecordType::CAA,
            vec![Data::caa(0, "issue", "ca.example.net")],
            vec!["0 issue \"ca.example.net\"".to_owned()],
        ),
        (
            "example.test",
            RecordType::NS,
            vec![
                Data::name("ns1.example.test"),
                Data::name("ns2.example.net"),
            ],
            vec![
                "ns1.example.test.".to_owned(),
                "ns2.example.net.".to_owned(),
            ],
        ),
        (
            "_25._tcp.mx1.example.test",
            RecordType::TLSA,
            vec![Data::Raw(tlsa)],
            vec![format!("3 1 1 {}", "CD".repeat(32))],
        ),
    ];
    for (owner, rtype, values, _) in &served {
        for value in values {
            mock.add(owner, rtype.code().unwrap(), 300, value.clone());
        }
    }
    let inspector = static_inspector(&[mock.addr()]);
    let asked: Vec<(&str, RecordType)> = served
        .iter()
        .map(|(owner, rtype, ..)| (*owner, *rtype))
        .collect();
    let seen = observed(&inspector, ZONE, &asked).await;
    for ((owner, rtype, _, text), seen) in served.iter().zip(&seen) {
        // The values are what the crate's own parser gives for the record's text, sorted.
        let mut expected: Vec<String> = text
            .iter()
            .map(|text| parse(*rtype, text).as_str().to_owned())
            .collect();
        expected.sort();
        assert_eq!(seen, &expected, "{owner} {rtype}");
    }
}

/// PTR and NS under `in-addr.arpa` and `ip6.arpa`: the owner names of reverse zones are
/// ordinary names to the inspector, and the PTR target is read from compressed RDATA.
#[tokio::test]
async fn ptr_and_ns_are_read_in_reverse_zones() {
    const V4_ZONE: &str = "2.0.192.in-addr.arpa";
    const V4_HOST: &str = "10.2.0.192.in-addr.arpa";
    const V6_ZONE: &str = "8.b.d.0.1.0.0.2.ip6.arpa";
    // 2001:db8::10
    const V6_HOST: &str =
        "0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    let mock = DnsMock::start(Role::Authoritative).await;
    for zone in [V4_ZONE, V6_ZONE] {
        mock.serve_zone(zone);
        mock.add(zone, TYPE_NS, 300, Data::name("ns1.example.test"));
        mock.add(zone, TYPE_NS, 300, Data::name("ns2.example.test"));
    }
    mock.add(V4_HOST, TYPE_PTR, 300, Data::name("www.example.test"));
    mock.add(V6_HOST, TYPE_PTR, 300, Data::name("WWW.Example.Test"));
    // Two PTR records at one name are one rrset.
    mock.add(V6_HOST, TYPE_PTR, 300, Data::name("alias.example.test"));
    let inspector = static_inspector(&[mock.addr()]);

    let text = |rtype: RecordType, text: &str| parse(rtype, text).as_str().to_owned();
    let ns = vec![
        text(RecordType::NS, "ns1.example.test."),
        text(RecordType::NS, "ns2.example.test."),
    ];
    let seen = observed(
        &inspector,
        V4_ZONE,
        &[(V4_HOST, RecordType::PTR), (V4_ZONE, RecordType::NS)],
    )
    .await;
    assert_eq!(seen, vec![vec!["www.example.test.".to_owned()], ns.clone()]);
    let seen = observed(
        &inspector,
        V6_ZONE,
        &[(V6_HOST, RecordType::PTR), (V6_ZONE, RecordType::NS)],
    )
    .await;
    assert_eq!(
        seen,
        vec![
            vec![
                "alias.example.test.".to_owned(),
                "www.example.test.".to_owned()
            ],
            ns
        ]
    );
    // The values compare with the crate's record model, as for every other type.
    let answer = inspector
        .query_server(mock.addr(), &question(V4_HOST, RecordType::PTR))
        .await;
    assert_eq!(
        records(&answer),
        &[parse(RecordType::PTR, "www.example.test.")]
    );
    // An address without a PTR record is absence, not a failure.
    let missing = question("11.2.0.192.in-addr.arpa", RecordType::PTR);
    assert_eq!(
        inspector.query_server(mock.addr(), &missing).await,
        Answer::NxDomain
    );
    // Through a resolver the same names work.
    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(V4_HOST, TYPE_PTR, 300, Data::name("www.example.test"));
    let recursive = resolver_inspector(&[resolver.addr()])
        .query_recursive(&question(V4_HOST, RecordType::PTR))
        .await;
    assert_eq!(
        records(&recursive[0].1),
        &[parse(RecordType::PTR, "www.example.test.")]
    );
}

// ---------------------------------------------------------------------------------------------
// The source of a list, and calls pinned to it

#[tokio::test]
async fn a_discovery_names_its_source_and_later_calls_ask_its_servers() {
    // A static list: the source is the configuration, and nothing is asked to find it.
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    mock.add(
        ZONE,
        TYPE_MX,
        60,
        Data::Mx(10, "mx.example.test".to_owned()),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let found = inspector.discover(&name(ZONE)).await.unwrap();
    assert_eq!(found.source(), NsSource::Static);
    assert_eq!(found.source().as_str(), "static");
    assert_eq!(found.zone(), &name(ZONE));
    assert_eq!(found.servers(), [NameServer::new(None, mock.addr())]);
    assert!(mock.log().is_empty());

    // Two rounds and a wait, all at the servers of that one value.
    let rows = inspector
        .observe_at(&found, &[question(CHALLENGE, RecordType::TXT)])
        .await
        .unwrap();
    assert_eq!(records(&rows[0].1[0]), &[txt("v")]);
    let rows = inspector
        .observe_at(&found, &[question(ZONE, RecordType::MX)])
        .await
        .unwrap();
    assert_eq!(rows[0].0, NameServer::new(None, mock.addr()));
    assert_eq!(records(&rows[0].1[0]).len(), 1);
    let expectation = Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("v")]),
    );
    let report = inspector
        .wait_at(&found, std::slice::from_ref(&expectation), &quick())
        .await
        .unwrap();
    assert_eq!(report.source, NsSource::Static);
    assert_eq!(mock.log().len(), 3);
    // A wait that discovers for itself names the source too.
    let report = inspector
        .wait(&name(ZONE), &[expectation], &quick())
        .await
        .unwrap();
    assert_eq!(report.source, NsSource::Static);
    // A name outside the zone of the list is refused.
    let err = inspector
        .observe_at(&found, &[question("example.net", RecordType::TXT)])
        .await
        .unwrap_err();
    assert!(
        matches!(err, InspectorError::InvalidInput { .. }),
        "{err:?}"
    );

    // Through resolvers: the source says so, and the list is the one `name_servers` returns.
    let resolver = delegation_resolver(&[[192, 0, 2, 1], [198, 51, 100, 2]]).await;
    let inspector = resolver_inspector(&[resolver.addr()]);
    let found = inspector.discover(&name(ZONE)).await.unwrap();
    assert_eq!(found.source(), NsSource::Recursive);
    assert_eq!(found.source().as_str(), "recursive");
    assert_eq!(
        found.servers(),
        inspector.name_servers(&name(ZONE)).await.unwrap()
    );
    assert_eq!(found.servers().len(), 2);
}

// ---------------------------------------------------------------------------------------------
// One deadline for a whole check

#[tokio::test]
async fn calls_through_within_end_at_one_deadline() {
    // A server that never answers and a query timeout far longer than the budget.
    let silent = silent_socket().await;
    let silent_addr = silent.local_addr().unwrap();
    let live = authoritative().await;
    live.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let mut config = static_config(&[live.addr(), silent_addr], Duration::from_secs(20));
    config.resolvers = vec![silent_addr];
    let inspector = Inspector::new(config).unwrap();
    let questions = [question(CHALLENGE, RecordType::TXT)];

    let budget = Duration::from_millis(400);
    let started = Instant::now();
    let check = inspector.within(budget);
    assert!(check.remaining() <= budget);
    // The CNAME lookup, the discovery and the round share the 400 ms.
    let lookup = follow_cname(&check, &name(CHALLENGE), 8).await;
    assert!(
        matches!(lookup, Err(CnameError::Lookup { .. })),
        "{lookup:?}"
    );
    let found = check.discover(&name(ZONE)).await.unwrap();
    let rows = check.observe_at(&found, &questions).await.unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= budget, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert_eq!(check.remaining(), Duration::ZERO);
    // Past the deadline nothing was sent to either server; both rows say so.
    assert_eq!(rows[0].1[0], Answer::Timeout);
    assert_eq!(rows[1].1[0], Answer::Timeout);
    assert!(live.log().is_empty());
    // Every further call through the same value returns at once.
    let again = Instant::now();
    assert_eq!(
        check.query_server(live.addr(), &questions[0]).await,
        Answer::Timeout
    );
    assert_eq!(
        check.query_recursive(&questions[0]).await,
        vec![(silent_addr, Answer::Timeout)]
    );
    let rows = check.observe(&name(ZONE), &questions).await.unwrap();
    assert_eq!(rows[0].1[0], Answer::Timeout);
    assert!(again.elapsed() < Duration::from_secs(5));
    assert!(live.log().is_empty());

    // A budget that is not used up changes nothing: the live server answers, the silent one
    // is cut at the deadline instead of the 20 s query timeout.
    let started = Instant::now();
    let check = inspector.within(Duration::from_secs(2));
    let rows = check.observe(&name(ZONE), &questions).await.unwrap();
    assert_eq!(records(&rows[0].1[0]), &[txt("v")]);
    assert_eq!(rows[1].1[0], Answer::Timeout);
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(15), "{elapsed:?}");
    drop(silent);
}

#[tokio::test]
async fn a_discovery_cut_by_the_deadline_is_a_timed_out_discovery() {
    let silent = silent_socket().await;
    let mut config = resolver_config(&[silent.local_addr().unwrap()]);
    config.query_timeout = Duration::from_secs(20);
    config.discovery_timeout = Duration::from_secs(60);
    let inspector = Inspector::new(config).unwrap();
    let started = Instant::now();
    let err = inspector
        .within(Duration::from_millis(300))
        .discover(&name(ZONE))
        .await
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(15));
    match &err {
        InspectorError::NoNameServers { cause, detail, .. } => {
            assert_eq!(*cause, DiscoveryFailure::TimedOut, "{detail}");
            assert!(detail.contains("deadline"), "{detail}");
        }
        other => panic!("{other:?}"),
    }
    assert!(err.is_retryable());
}

// ---------------------------------------------------------------------------------------------
// A test stand: one stub server for everything

/// The seam an application's test stand uses: one stub that never sets AA is the only resolver
/// and the only server of the static list. Discovery, the rounds, the wait, the CNAME chain
/// and the question to the resolvers all go to it, and it sees every one of them.
#[tokio::test]
async fn one_stub_serves_discovery_rounds_and_cname_following() {
    let stub = DnsMock::start(Role::Recursive).await;
    stub.add(
        ZONE,
        TYPE_MX,
        60,
        Data::Mx(10, "mx.example.test".to_owned()),
    );
    stub.add(ZONE, TYPE_NS, 60, Data::name("ns1.example.test"));
    stub.add(
        CHALLENGE,
        TYPE_CNAME,
        60,
        Data::name("x.validation.example.test"),
    );
    stub.add(
        "x.validation.example.test",
        TYPE_TXT,
        60,
        Data::txt(&[b"digest"]),
    );
    let mut config = static_config(&[stub.addr()], Duration::from_secs(2));
    config.resolvers = vec![stub.addr()];
    config.accept_static_without_aa = true;
    let inspector = Inspector::new(config).unwrap();

    let found = inspector.discover(&name(ZONE)).await.unwrap();
    assert_eq!(found.source(), NsSource::Static);
    assert_eq!(found.servers(), [NameServer::new(None, stub.addr())]);
    assert!(stub.log().is_empty(), "a static list asks nobody");

    // The CNAME chain, through the resolvers: the stub.
    let chain = follow_cname(&inspector, &name(CHALLENGE), 8).await.unwrap();
    assert_eq!(chain.links, vec![name("x.validation.example.test")]);
    // A round and a wait, through the static list: the stub, read without AA.
    let rows = inspector
        .observe_at(
            &found,
            &[
                question(ZONE, RecordType::MX),
                question(ZONE, RecordType::NS),
                question("x.validation.example.test", RecordType::TXT),
                question("missing.example.test", RecordType::TXT),
            ],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(
        records(&rows[0].1[0]),
        &[parse(RecordType::MX, "10 mx.example.test.")]
    );
    assert_eq!(
        records(&rows[0].1[1]),
        &[parse(RecordType::NS, "ns1.example.test.")]
    );
    assert_eq!(records(&rows[0].1[2]), &[txt("digest")]);
    assert_eq!(rows[0].1[3], Answer::NxDomain);
    let report = inspector
        .wait(
            &name(ZONE),
            &[Expectation::new(
                question("x.validation.example.test", RecordType::TXT),
                Condition::Present(vec![txt("digest")]),
            )],
            &quick(),
        )
        .await
        .unwrap();
    assert_eq!(report.source, NsSource::Static);
    assert_eq!(report.servers[0].server.query_addr(), Some(stub.addr()));
    // The resolvers themselves: the stub.
    let recursive = inspector
        .query_recursive(&question(ZONE, RecordType::MX))
        .await;
    assert_eq!(recursive.len(), 1);
    assert_eq!(recursive[0].0, stub.addr());

    // Two CNAME lookups, four questions of the round, one of the wait, one to the resolver:
    // the stub received each of them, once.
    let log = stub.log();
    assert_eq!(log.len(), 8, "{log:?}");
    assert_eq!(stub.count(CHALLENGE, TYPE_CNAME), 1);
    assert_eq!(stub.count("x.validation.example.test", TYPE_CNAME), 1);
    assert_eq!(stub.count("x.validation.example.test", TYPE_TXT), 2);
    assert_eq!(stub.count(ZONE, TYPE_MX), 2);
    assert_eq!(stub.count(ZONE, TYPE_NS), 1);
    assert_eq!(stub.count("missing.example.test", TYPE_TXT), 1);
}

// ---------------------------------------------------------------------------------------------
// Discovery from the root

fn root_config(roots: &[SocketAddr]) -> InspectorConfig {
    let mut config = InspectorConfig::default();
    config.resolvers = Vec::new();
    config.discovery = NsDiscovery::Iterative(roots.to_vec());
    config.query_timeout = Duration::from_secs(2);
    config
}

/// A stub that serves what a root server serves: the root zone, with its SOA and an NS set
/// named under `root-servers.net`, and that zone with the addresses of the two names.
fn stub_root(stub: &DnsMock) {
    stub.serve_zone(".");
    stub.serve_zone("root-servers.net");
    stub.add(
        ".",
        TYPE_SOA,
        300,
        Data::Soa {
            mname: "a.root-servers.net".to_owned(),
            rname: "hostmaster.example.net".to_owned(),
            serial: 1,
            refresh: 1800,
            retry: 900,
            expire: 604_800,
            minimum: 86_400,
        },
    );
    stub.add(".", TYPE_NS, 300, Data::name("a.root-servers.net"));
    stub.add(".", TYPE_NS, 300, Data::name("b.root-servers.net"));
    stub.add("a.root-servers.net", TYPE_A, 300, Data::a([192, 0, 2, 1]));
    stub.add(
        "b.root-servers.net",
        TYPE_A,
        300,
        Data::a([198, 51, 100, 2]),
    );
}

/// The rows of the servers of [`stub_root`].
fn stub_root_rows() -> Vec<(String, Option<String>, Option<NotAsked>)> {
    vec![
        row("a.root-servers.net.", Some("192.0.2.1:53"), None),
        row("b.root-servers.net.", Some("198.51.100.2:53"), None),
    ]
}

/// The root hints are a setting: with a stub in their place the descent starts at the stub, and
/// every question of the discovery goes to it. The stub serves the root zone and the zone of the
/// root servers' names with authority, which is what a root server answers for, so the descent
/// of the root zone ends at its first server; a truncated answer on the way is asked again over
/// TCP like any other question.
#[tokio::test]
async fn discovery_from_a_stub_root_asks_the_stub_and_nobody_else() {
    let stub = DnsMock::start(Role::Authoritative).await;
    stub_root(&stub);
    stub.push(Fault::new(Action::Truncate).times(1));
    let capture = capture();
    let offset = capture.0.lock().unwrap().len();

    let inspector = Inspector::new(root_config(&[stub.addr()])).unwrap();
    let found = inspector.discover(&DomainName::root()).await.unwrap();
    assert_eq!(found.source(), NsSource::Iterative);
    assert_eq!(found.source().as_str(), "iterative");
    assert!(!found.from_delegation());
    assert_eq!(rows(found.servers()), stub_root_rows());

    // The NS set and one address per name server, with recursion not desired; the first of
    // them twice, over UDP and then over TCP.
    let log = stub.log();
    assert_eq!(log.len(), 4, "{log:?}");
    assert!(log.iter().all(|query| !query.recursion_desired), "{log:?}");
    assert_eq!(stub.count(".", TYPE_NS), 2);
    assert_eq!(log[0].proto, Proto::Udp);
    assert_eq!(log[1].proto, Proto::Tcp);
    assert_eq!(stub.count("a.root-servers.net", TYPE_A), 1);
    assert_eq!(stub.count("b.root-servers.net", TYPE_A), 1);
    // One event per question that was needed, each for the stub. (That no other address is
    // asked is held by the unit tests of the descent, which see every exchange.)
    let events = query_events(capture, offset, stub.addr());
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(
        events.iter().all(|line| line.contains("recursion=false")),
        "{events:?}"
    );

    // The finished list is cached: nothing more is asked.
    assert_eq!(
        inspector
            .name_servers(&DomainName::root())
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(stub.log().len(), 4);
}

/// A referral read from the wire: the stub is the root and delegates the zone to a server
/// whose glue is a loopback address. The address policy keeps the inspector from asking it,
/// the server is reported as a row that is not asked, and the stub saw one question.
#[tokio::test]
async fn a_referral_from_the_root_does_not_send_a_question_to_a_refused_address() {
    let stub = DnsMock::start(Role::Authoritative).await;
    stub.serve_zone("test");
    stub.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    stub.add("ns1.example.test", TYPE_A, 300, Data::a([127, 0, 0, 1]));
    let capture = capture();
    let offset = capture.0.lock().unwrap().len();

    let inspector = Inspector::new(root_config(&[stub.addr()])).unwrap();
    let servers = inspector.name_servers(&name(ZONE)).await.unwrap();
    assert_eq!(
        rows(&servers),
        vec![row(
            "ns1.example.test.",
            Some("127.0.0.1:53"),
            Some(NotAsked::AddressRefused(AddressRefusal::Loopback))
        )]
    );
    assert_eq!(servers[0].query_addr(), None);
    let log = stub.log();
    assert_eq!(log.len(), 1, "{log:?}");
    assert_eq!(log[0].name, "example.test.");
    assert_eq!(log[0].rtype, TYPE_NS);
    // The question that was answered with the referral says so in its event.
    let events = query_events(capture, offset, stub.addr());
    assert_eq!(events.len(), 1, "{events:?}");
    assert!(events[0].contains("answer=\"referral\""), "{events:?}");
    assert!(!events[0].contains("example.test"), "{events:?}");
    // The list is the parent's delegation, not the zone's own NS set, and says so, also in
    // the report of a wait over it.
    let found = inspector.discover(&name(ZONE)).await.unwrap();
    assert!(found.from_delegation());
    let err = inspector
        .wait_at(
            &found,
            &[Expectation::new(
                question(CHALLENGE, RecordType::TXT),
                Condition::Exact(Vec::new()),
            )],
            &quick(),
        )
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(report.from_delegation);
}

#[tokio::test]
async fn a_root_that_does_not_answer_is_root_unreachable_and_the_application_falls_back() {
    let silent = silent_socket().await;
    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(
        ZONE,
        TYPE_MX,
        60,
        Data::Mx(10, "mx.example.test".to_owned()),
    );
    let mut config = root_config(&[silent.local_addr().unwrap()]);
    config.query_timeout = Duration::from_millis(300);
    config.resolvers = vec![resolver.addr()];
    let inspector = Inspector::new(config).unwrap();

    let err = inspector.discover(&name(ZONE)).await.unwrap_err();
    match &err {
        InspectorError::NoNameServers { cause, .. } => {
            assert_eq!(*cause, DiscoveryFailure::RootUnreachable, "{err:?}");
        }
        other => panic!("{other:?}"),
    }
    assert!(err.is_retryable());
    // Nothing was sent to the resolver by the discovery: the fallback is the application's.
    assert!(resolver.log().is_empty());
    let answers = inspector
        .query_recursive(&question(ZONE, RecordType::MX))
        .await;
    assert_eq!(answers[0].0, resolver.addr());
    assert_eq!(
        records(&answers[0].1),
        &[parse(RecordType::MX, "10 mx.example.test.")]
    );
}

#[test]
fn the_root_hints_are_checked_at_construction() {
    let detail = |config: InspectorConfig| match Inspector::new(config) {
        Err(InspectorError::Config { detail, .. }) => detail,
        other => panic!("expected a configuration error, got {other:?}"),
    };
    let v4: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let v6: SocketAddr = "[2001:db8::1]:53".parse().unwrap();
    assert!(detail(root_config(&[])).contains("at least one root hint"));
    assert!(detail(root_config(&vec![v4; 33])).contains("more than 32"));
    assert!(detail(root_config(&["192.0.2.1:0".parse().unwrap()])).contains("port 0"));
    assert!(detail(root_config(&["0.0.0.0:53".parse().unwrap()])).contains("unspecified"));
    assert!(detail(root_config(&[v6])).contains("address families"));
    let mut both = root_config(&[v6]);
    both.ip_families = IpFamilies::Both;
    assert!(Inspector::new(both).is_ok());
    let mut only_v6 = root_config(&[v4]);
    only_v6.ip_families = IpFamilies::V6;
    assert!(detail(only_v6).contains("address families"));
    // Loopback and private hints are the application's choice, and no resolver is needed.
    assert!(Inspector::new(root_config(&["127.0.0.1:5353".parse().unwrap()])).is_ok());
    assert!(Inspector::new(root_config(&["10.0.0.1:53".parse().unwrap()])).is_ok());

    // The compiled-in hints: thirteen servers in each family, all on port 53.
    let NsDiscovery::Iterative(roots) = NsDiscovery::from_root() else {
        panic!("from_root is discovery from the root");
    };
    assert_eq!(roots, ROOT_SERVERS);
    assert_eq!(roots.iter().filter(|root| root.is_ipv4()).count(), 13);
    assert_eq!(roots.iter().filter(|root| root.is_ipv6()).count(), 13);
    assert!(roots.iter().all(|root| root.port() == 53));
    let mut config = InspectorConfig::default();
    config.discovery = NsDiscovery::from_root();
    for families in [IpFamilies::V4, IpFamilies::V6, IpFamilies::Both] {
        config.ip_families = families;
        assert!(Inspector::new(config.clone()).is_ok());
    }
}

// ---------------------------------------------------------------------------------------------
// The zone of a name

fn soa_of(zone: &str) -> Data {
    Data::Soa {
        mname: format!("ns1.{zone}"),
        rname: format!("hostmaster.{zone}"),
        serial: 1,
        refresh: 3600,
        retry: 600,
        expire: 86_400,
        minimum: 60,
    }
}

/// `example.test` and its child zone `sub.example.test`, each with a SOA record, a name
/// server under `example.net` and a few names: what one server that answers for both holds.
fn parent_and_child(mock: &DnsMock) {
    for (zone, ns, address) in [
        (ZONE, "ns1.example.net", [192, 0, 2, 1]),
        ("sub.example.test", "ns2.example.net", [192, 0, 2, 2]),
    ] {
        mock.add(zone, TYPE_SOA, 300, soa_of(zone));
        mock.add(zone, TYPE_NS, 300, Data::name(ns));
        mock.add(ns, TYPE_A, 300, Data::a(address));
    }
    mock.add("www.example.test", TYPE_A, 60, Data::a([192, 0, 2, 80]));
    // `b.example.test` has no records of its own: an empty non-terminal.
    mock.add("a.b.example.test", TYPE_A, 60, Data::a([192, 0, 2, 81]));
    mock.add(
        "alias.example.test",
        TYPE_CNAME,
        60,
        Data::name("target.other.test"),
    );
    mock.add("other.test", TYPE_SOA, 300, soa_of("other.test"));
    mock.add("www.sub.example.test", TYPE_A, 60, Data::a([192, 0, 2, 82]));
}

/// The names of [`parent_and_child`] and the zone each belongs to.
const ZONES_OF_NAMES: &[(&str, &str)] = &[
    // An apex.
    ("example.test", "example.test"),
    // A name below it.
    ("www.example.test", "example.test"),
    // A name that does not exist, also several labels down.
    ("nope.example.test", "example.test"),
    ("x.y.nope.example.test", "example.test"),
    // An empty non-terminal.
    ("b.example.test", "example.test"),
    // A CNAME into another zone: the zone is the one that holds the CNAME.
    ("alias.example.test", "example.test"),
    // The apex of a delegated child, and names under it: the child, not the parent.
    ("sub.example.test", "sub.example.test"),
    ("www.sub.example.test", "sub.example.test"),
    ("nope.sub.example.test", "sub.example.test"),
];

#[tokio::test]
async fn the_zone_of_a_name_with_a_static_list_is_what_its_servers_say() {
    let mock = DnsMock::start(Role::Authoritative).await;
    mock.serve_zone(ZONE);
    mock.serve_zone("sub.example.test");
    parent_and_child(&mock);
    let inspector = static_inspector(&[mock.addr()]);
    for (asked, zone) in ZONES_OF_NAMES {
        let found = inspector.discover_zone_of(&name(asked)).await.unwrap();
        assert_eq!(found.zone(), &name(zone), "{asked}");
        assert_eq!(found.source(), NsSource::Static);
        assert_eq!(found.servers(), [NameServer::new(None, mock.addr())]);
    }
    // The result pins a round like any discovery, for any name of the zone it names.
    let found = inspector
        .discover_zone_of(&name("nope.example.test"))
        .await
        .unwrap();
    let rows = inspector
        .observe_at(&found, &[question("www.example.test", RecordType::A)])
        .await
        .unwrap();
    assert_eq!(
        records(&rows[0].1[0]),
        &[parse(RecordType::A, "192.0.2.80")]
    );
    // A name outside every zone of the list: its servers name no zone for it.
    let err = inspector
        .discover_zone_of(&name("www.elsewhere.test"))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, InspectorError::NoNameServers { cause: DiscoveryFailure::Other, detail, .. }
            if detail.contains("refused")),
        "{err:?}"
    );
    // Every question was `name SOA` or the round's, with recursion not desired.
    let log = mock.log();
    assert!(log.iter().all(|query| !query.recursion_desired), "{log:?}");
    // One question per name; the CNAME costs a second one, for the name above it.
    assert_eq!(mock.count("nope.example.test", TYPE_SOA), 2);
    assert_eq!(mock.count("alias.example.test", TYPE_SOA), 1);
    assert_eq!(mock.count(ZONE, TYPE_SOA), 2);
}

#[tokio::test]
async fn the_zone_of_a_name_through_resolvers_and_its_name_servers() {
    let resolver = DnsMock::start(Role::Recursive).await;
    parent_and_child(&resolver);
    let inspector = resolver_inspector(&[resolver.addr()]);
    for (asked, zone) in ZONES_OF_NAMES {
        let found = inspector.discover_zone_of(&name(asked)).await.unwrap();
        assert_eq!(found.zone(), &name(zone), "{asked}");
        assert_eq!(found.source(), NsSource::Recursive);
        let expected = if *zone == ZONE {
            row("ns1.example.net.", Some("192.0.2.1:53"), None)
        } else {
            row("ns2.example.net.", Some("192.0.2.2:53"), None)
        };
        assert_eq!(rows(found.servers()), vec![expected], "{asked}");
    }
    let log = resolver.log();
    assert!(log.iter().all(|query| query.recursion_desired), "{log:?}");
    // One SOA question per name, whatever its depth; the name that is a CNAME one more.
    assert_eq!(resolver.count("x.y.nope.example.test", TYPE_SOA), 1);
    assert_eq!(resolver.count("y.nope.example.test", TYPE_SOA), 0);
    assert_eq!(resolver.count("alias.example.test", TYPE_SOA), 1);
    // Each zone's servers were discovered once and then came from the cache.
    assert_eq!(resolver.count(ZONE, TYPE_NS), 1);
    assert_eq!(resolver.count("sub.example.test", TYPE_NS), 1);
    // The zone found for a name is cached too.
    let before = resolver.log().len();
    inspector
        .discover_zone_of(&name("www.sub.example.test"))
        .await
        .unwrap();
    assert_eq!(resolver.log().len(), before);
}

// ---------------------------------------------------------------------------------------------
// DS at the parent side of a cut

/// The DS record [`parent_and_child`] gets at the delegation of `sub.example.test`.
fn sub_ds() -> Ds {
    Ds {
        key_tag: 2371,
        algorithm: 13,
        digest_type: 2,
        digest: (0..32).collect(),
    }
}

fn add_sub_ds(mock: &DnsMock) {
    let ds = sub_ds();
    mock.add(
        "sub.example.test",
        TYPE_DS,
        300,
        Data::ds(ds.key_tag, ds.algorithm, ds.digest_type, &ds.digest),
    );
}

/// A DS question is asked at the servers of the parent zone (design section 8.13): the zone of
/// the name's parent, which is the parent zone at a cut and the name's own zone elsewhere. The
/// value seen is the typed canonical text, equal to the typed value and to its generic form.
#[tokio::test]
async fn a_ds_question_goes_to_the_parent_zone_with_a_static_list() {
    let mock = DnsMock::start(Role::Authoritative).await;
    mock.serve_zone(ZONE);
    mock.serve_zone("sub.example.test");
    parent_and_child(&mock);
    add_sub_ds(&mock);
    let inspector = static_inspector(&[mock.addr()]);
    for (asked, zone) in [
        // A cut: the parent zone.
        ("sub.example.test", ZONE),
        // Not a cut: the name's own zone, as for any type.
        ("www.example.test", ZONE),
        ("www.sub.example.test", "sub.example.test"),
        ("x.y.nope.example.test", ZONE),
    ] {
        let found = inspector
            .discover_zone_for(&question(asked, RecordType::DS))
            .await
            .unwrap();
        assert_eq!(found.zone(), &name(zone), "{asked}");
        // Every other type: the zone of the name itself.
        let other = inspector
            .discover_zone_for(&question(asked, RecordType::TXT))
            .await
            .unwrap();
        let own = inspector.discover_zone_of(&name(asked)).await.unwrap();
        assert_eq!(other.zone(), own.zone(), "{asked}");
    }
    let ds = question("sub.example.test", RecordType::DS);
    let parent = inspector.discover_zone_for(&ds).await.unwrap();
    let rows = inspector
        .observe_at(&parent, std::slice::from_ref(&ds))
        .await
        .unwrap();
    let seen = records(&rows[0].1[0]);
    let expected = sub_ds().to_data().unwrap();
    assert_eq!(seen, std::slice::from_ref(&expected));
    assert_eq!(
        expected.as_str(),
        "2371 13 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    );
    assert_eq!(Ds::from_data(&seen[0]).unwrap(), sub_ds());
    let wire = expected.to_wire(RecordType::DS).unwrap();
    let generic = format!(
        "\\# {} {}",
        wire.len(),
        wire.iter().map(|o| format!("{o:02x}")).collect::<String>()
    );
    assert_eq!(parse(RecordType::DS, &generic), expected);
    // A wait at the parent's servers sees it too.
    let expectation = Expectation::new(ds.clone(), Condition::Exact(vec![expected]));
    let options = WaitOptions::new(Duration::from_secs(5));
    inspector
        .wait(&name(ZONE), &[expectation], &options)
        .await
        .unwrap();
    // `resolve` asks the parent's servers as well.
    let resolution = inspector.resolve(&ds).await.unwrap();
    assert_eq!(resolution.links.len(), 1);
    assert_eq!(resolution.links[0].zone(), &name(ZONE));
    assert_eq!(
        records(&resolution.answers().unwrap()[0].1),
        &[sub_ds().to_data().unwrap()]
    );
}

/// A DS question at the apex of the zone a round asks is refused before anything is sent, and so
/// is one at the root, which has no parent.
#[tokio::test]
async fn a_ds_question_at_the_apex_of_the_asked_zone_or_at_the_root_is_refused() {
    let mock = DnsMock::start(Role::Authoritative).await;
    mock.serve_zone(ZONE);
    mock.serve_zone("sub.example.test");
    parent_and_child(&mock);
    add_sub_ds(&mock);
    let inspector = static_inspector(&[mock.addr()]);
    let sub = name("sub.example.test");
    let child = inspector.discover(&sub).await.unwrap();
    let ds = question("sub.example.test", RecordType::DS);
    let expectation = Expectation::new(ds.clone(), Condition::Exact(Vec::new()));
    let options = WaitOptions::new(Duration::from_secs(5));
    let refused = |result: Result<(), InspectorError>| match result {
        Err(InspectorError::InvalidInput { detail, .. }) => {
            assert!(detail.contains("parent zone"), "{detail}");
        }
        other => panic!("{other:?}"),
    };
    refused(
        inspector
            .observe(&sub, std::slice::from_ref(&ds))
            .await
            .map(drop),
    );
    refused(
        inspector
            .observe_at(&child, std::slice::from_ref(&ds))
            .await
            .map(drop),
    );
    refused(
        inspector
            .wait(&sub, std::slice::from_ref(&expectation), &options)
            .await
            .map(drop),
    );
    refused(
        inspector
            .wait_at(&child, std::slice::from_ref(&expectation), &options)
            .await
            .map(drop),
    );
    assert_eq!(mock.count("sub.example.test", TYPE_DS), 0);
    // The root: no parent, no DS rrset.
    let root = question(".", RecordType::DS);
    for result in [
        inspector.discover_zone_for(&root).await.map(drop),
        inspector.resolve(&root).await.map(drop),
        inspector
            .observe(&DomainName::root(), std::slice::from_ref(&root))
            .await
            .map(drop),
    ] {
        assert!(
            matches!(result, Err(InspectorError::InvalidInput { .. })),
            "{result:?}"
        );
    }
    assert_eq!(mock.count(".", TYPE_DS), 0);
}

/// Through resolvers, the servers found for a DS question at a cut are those of the parent zone,
/// not those of the child.
#[tokio::test]
async fn a_ds_question_at_a_cut_finds_the_parents_servers_through_resolvers() {
    let resolver = DnsMock::start(Role::Recursive).await;
    parent_and_child(&resolver);
    let inspector = resolver_inspector(&[resolver.addr()]);
    let found = inspector
        .discover_zone_for(&question("sub.example.test", RecordType::DS))
        .await
        .unwrap();
    assert_eq!(found.zone(), &name(ZONE));
    assert_eq!(
        rows(found.servers()),
        vec![row("ns1.example.net.", Some("192.0.2.1:53"), None)]
    );
    let child = inspector
        .discover_zone_for(&question("sub.example.test", RecordType::NS))
        .await
        .unwrap();
    assert_eq!(
        rows(child.servers()),
        vec![row("ns2.example.net.", Some("192.0.2.2:53"), None)]
    );
    // The question asked to find the zone is the parent's SOA, once.
    assert_eq!(resolver.count(ZONE, TYPE_SOA), 1);
}

/// The root hints pointed at a stub that serves what a root server serves: the search for the
/// zone of a name starts at the stub and every question of it goes there. A name under a
/// top-level domain that does not exist belongs to the root zone, by the stub's NXDOMAIN with
/// the root's SOA; a top-level zone the root's servers serve themselves is that zone. (That no
/// other address is asked is held by the unit tests of the descent, which see every exchange;
/// here the servers found are documentation addresses nothing is sent to.)
#[tokio::test]
async fn the_zone_of_a_name_from_a_stub_root_asks_the_stub() {
    let stub = DnsMock::start(Role::Authoritative).await;
    stub_root(&stub);
    stub.serve_zone("served");
    stub.add("served", TYPE_SOA, 300, soa_of("served"));
    stub.add("served", TYPE_NS, 300, Data::name("a.root-servers.net"));
    let inspector = Inspector::new(root_config(&[stub.addr()])).unwrap();
    for (asked, zone) in [
        (".", "."),
        ("nope", "."),
        ("www.nope", "."),
        ("a.b.nope", "."),
        ("served", "served"),
    ] {
        let found = inspector.discover_zone_of(&name(asked)).await.unwrap();
        assert_eq!(found.zone(), &name(zone), "{asked}");
        assert_eq!(found.source(), NsSource::Iterative);
        assert!(!found.from_delegation());
        let mut expected = stub_root_rows();
        if zone != "." {
            expected.truncate(1);
        }
        assert_eq!(rows(found.servers()), expected, "{asked}");
    }
    let log = stub.log();
    assert!(log.iter().all(|query| !query.recursion_desired), "{log:?}");
    // Five names, a SOA question each; then for each of the two zones its NS set and one
    // address per name server, once (addresses are not kept from one discovery to the next);
    // the list of the root zone came from the cache after its first discovery.
    assert_eq!(
        log.iter().filter(|query| query.rtype == TYPE_SOA).count(),
        5,
        "{log:?}"
    );
    assert_eq!(log.len(), 10, "{log:?}");
}

/// A network that answers DNS at the root's addresses itself, with data of its own and the AA
/// flag, as a local resolver that serves local zones (split horizon) does: what it says about
/// a name below a top-level domain is not a root server's answer. Discovery, the zone of a name
/// and a chain all end in `RootUnreachable`, and none of them reports the local data as found
/// from the root. Its NXDOMAIN for a name of its local zone carries that zone's SOA, not the
/// root's, and is no answer either.
#[tokio::test]
async fn a_network_that_answers_for_the_root_with_local_data_is_root_unreachable() {
    let local = DnsMock::start(Role::Authoritative).await;
    local.serve_zone(ZONE);
    local.add(ZONE, TYPE_SOA, 300, soa_of(ZONE));
    local.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    local.add("ns1.example.test", TYPE_A, 300, Data::a([10, 0, 0, 53]));
    local.add("mail.example.test", TYPE_A, 300, Data::a([10, 0, 0, 25]));
    let root_unreachable = |err: &InspectorError| match err {
        InspectorError::NoNameServers {
            cause,
            detail,
            remembered,
            ..
        } => {
            assert_eq!(*cause, DiscoveryFailure::RootUnreachable, "{err:?}");
            assert!(err.is_retryable());
            assert!(
                detail.contains("authoritative_below_a_top_level_domain"),
                "{err:?}"
            );
            assert!(!detail.contains("10.0.0."), "{err:?}");
            *remembered
        }
        other => panic!("{other:?}"),
    };

    let inspector = Inspector::new(root_config(&[local.addr()])).unwrap();
    let err = inspector.discover(&name(ZONE)).await.unwrap_err();
    assert_eq!(root_unreachable(&err), None);
    for asked in ["mail.example.test", "nope.example.test"] {
        let err = inspector.discover_zone_of(&name(asked)).await.unwrap_err();
        assert_eq!(root_unreachable(&err), None, "{asked}");
    }
    let chain = inspector
        .resolve(&question("mail.example.test", RecordType::A))
        .await
        .unwrap();
    assert!(chain.links.is_empty(), "{chain:?}");
    match &chain.end {
        ChainEnd::Failed {
            name: at, error, ..
        } => {
            assert_eq!(*at, name("mail.example.test"));
            assert_eq!(root_unreachable(error), None);
        }
        other => panic!("{other:?}"),
    }
    // One question each, to the one root hint.
    let log = local.log();
    assert_eq!(log.len(), 4, "{log:?}");
    assert_eq!(local.count(ZONE, TYPE_NS), 1);
    assert_eq!(local.count("mail.example.test", TYPE_SOA), 2);
    assert_eq!(local.count("nope.example.test", TYPE_SOA), 1);
    // Nothing is remembered by default.
    assert_eq!(inspector.root_unreachable(), None);

    // With the option on, the failure is remembered like any other failure at the root.
    let mut config = root_config(&[local.addr()]);
    config.root_unreachable_ttl = Duration::from_secs(60);
    let inspector = Inspector::new(config).unwrap();
    let err = inspector
        .discover_zone_of(&name("mail.example.test"))
        .await
        .unwrap_err();
    assert_eq!(root_unreachable(&err), None);
    assert!(inspector.root_unreachable().is_some());
    let err = inspector.discover(&name(ZONE)).await.unwrap_err();
    assert!(root_unreachable(&err).is_some());
    assert_eq!(local.log().len(), 5);
}

// ---------------------------------------------------------------------------------------------
// A question followed through CNAME links at the name servers

/// One server that answers for the zones `z0.test`, `z1.test`, … with authority; a CNAME out
/// of a zone is answered as that CNAME only.
async fn zones(count: usize) -> DnsMock {
    let mock = DnsMock::start(Role::Authoritative).await;
    for k in 0..count {
        let zone = format!("z{k}.test");
        mock.serve_zone(&zone);
        mock.add(&zone, TYPE_SOA, 300, soa_of(&zone));
    }
    mock
}

/// `c0.z0.test` CNAME `c1.z1.test` and so on, `links` links, with a TXT record at the end.
fn chain_across_zones(mock: &DnsMock, links: usize) {
    for k in 0..links {
        mock.add(
            &format!("c{k}.z{k}.test"),
            TYPE_CNAME,
            60,
            Data::name(&format!("c{}.z{}.test", k + 1, k + 1)),
        );
    }
    mock.add(
        &format!("c{links}.z{links}.test"),
        TYPE_TXT,
        60,
        Data::txt(&[b"end"]),
    );
}

#[tokio::test]
async fn a_cname_chain_is_followed_across_two_and_three_zones() {
    for links in [1usize, 2] {
        let mock = zones(links + 1).await;
        chain_across_zones(&mock, links);
        let inspector = static_inspector(&[mock.addr()]);
        let found = inspector
            .resolve(&question("c0.z0.test", RecordType::TXT))
            .await
            .unwrap();
        assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
        assert_eq!(found.links.len(), links + 1);
        for (k, link) in found.links.iter().enumerate() {
            assert_eq!(link.name, name(&format!("c{k}.z{k}.test")));
            assert_eq!(link.zone(), &name(&format!("z{k}.test")));
            assert_eq!(link.source(), NsSource::Static);
            assert_eq!(link.answers.len(), 1);
            assert_eq!(link.answers[0].0.query_addr(), Some(mock.addr()));
            assert!(link.servers_agree());
            if k < links {
                assert_eq!(
                    link.answers[0].1,
                    Answer::Cname(
                        TargetName::parse(&format!("c{}.z{}.test.", k + 1, k + 1)).unwrap()
                    )
                );
                assert_eq!(
                    link.target,
                    Some(name(&format!("c{}.z{}.test", k + 1, k + 1)))
                );
            } else {
                assert_eq!(link.target, None);
            }
        }
        assert_eq!(found.name(), &name(&format!("c{links}.z{links}.test")));
        assert_eq!(records(&found.answers().unwrap()[0].1), &[txt("end")]);
        assert!(found.servers_agree());
        // Per name the SOA question that finds its zone and the question itself, and for a
        // name that is a CNAME one SOA question more, for the name above it.
        assert_eq!(mock.log().len(), 3 * links + 2);
    }
}

#[tokio::test]
async fn a_cname_loop_and_a_chain_over_the_limit_end_the_walk_and_keep_the_links() {
    // A loop over two zones.
    let mock = zones(2).await;
    mock.add("a.z0.test", TYPE_CNAME, 60, Data::name("b.z1.test"));
    mock.add("b.z1.test", TYPE_CNAME, 60, Data::name("a.z0.test"));
    let inspector = static_inspector(&[mock.addr()]);
    let found = inspector
        .resolve(&question("a.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(
        matches!(&found.end, ChainEnd::Loop { name: at, .. } if *at == name("a.z0.test")),
        "{found:?}"
    );
    assert_eq!(found.links.len(), 2);
    assert!(found.answers().is_none());

    // Nine links against the default limit of eight: the ninth name was asked and is a CNAME
    // again, the tenth is not asked.
    assert_eq!(InspectorConfig::default().max_cname_links, 8);
    let mock = zones(10).await;
    chain_across_zones(&mock, 9);
    let inspector = static_inspector(&[mock.addr()]);
    let found = inspector
        .resolve(&question("c0.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(
        matches!(found.end, ChainEnd::TooLong { max: 8, .. }),
        "{found:?}"
    );
    assert_eq!(found.links.len(), 9);
    assert_eq!(mock.count("c9.z9.test", TYPE_TXT), 0);
    // Eight links are followed to the end.
    let mock = zones(9).await;
    chain_across_zones(&mock, 8);
    let inspector = static_inspector(&[mock.addr()]);
    let found = inspector
        .resolve(&question("c0.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
    assert_eq!(records(&found.answers().unwrap()[0].1), &[txt("end")]);

    // The limit is a setting with a ceiling.
    let mut config = static_config(&[mock.addr()], Duration::from_millis(500));
    config.max_cname_links = 2;
    let found = Inspector::new(config.clone())
        .unwrap()
        .resolve(&question("c0.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(
        matches!(found.end, ChainEnd::TooLong { max: 2, .. }),
        "{found:?}"
    );
    assert_eq!(found.links.len(), 3);
    config.max_cname_links = InspectorConfig::CNAME_LINKS_CEILING + 1;
    assert!(matches!(
        Inspector::new(config),
        Err(InspectorError::Config { .. })
    ));
}

/// A question for the CNAME record itself: the servers answer it with the record, which is the
/// answer, and the walk does not go on to the target. A name that is not a CNAME has no data of
/// the type, which is an answer as well.
#[tokio::test]
async fn a_question_for_the_cname_type_is_answered_by_the_record_and_not_followed() {
    let mock = zones(2).await;
    mock.add("a.z0.test", TYPE_CNAME, 60, Data::name("b.z1.test"));
    mock.add("b.z1.test", TYPE_TXT, 60, Data::txt(&[b"end"]));
    let inspector = static_inspector(&[mock.addr()]);
    let found = inspector
        .resolve(&question("a.z0.test", RecordType::CNAME))
        .await
        .unwrap();
    assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
    assert_eq!(found.links.len(), 1);
    let link = &found.links[0];
    assert_eq!(link.name, name("a.z0.test"));
    assert_eq!(link.zone(), &name("z0.test"));
    assert_eq!(link.target, None);
    assert!(link.servers_agree());
    assert_eq!(found.name(), &name("a.z0.test"));
    assert_eq!(
        records(&found.answers().unwrap()[0].1),
        &[parse(RecordType::CNAME, "b.z1.test.")]
    );
    // The zone of the name (the SOA question finds a CNAME there, so one more for the name
    // above it) and the question itself; nothing about the target.
    assert_eq!(mock.count("a.z0.test", TYPE_SOA), 1);
    assert_eq!(mock.count("z0.test", TYPE_SOA), 1);
    assert_eq!(mock.count("a.z0.test", TYPE_CNAME), 1);
    assert_eq!(mock.log().len(), 3, "{:?}", mock.log());

    let found = inspector
        .resolve(&question("b.z1.test", RecordType::CNAME))
        .await
        .unwrap();
    assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
    assert_eq!(found.links.len(), 1);
    assert_eq!(found.links[0].zone(), &name("z1.test"));
    assert_eq!(found.answers().unwrap()[0].1, Answer::NoData);
}

/// Two servers of one zone, one with the CNAME and one that still has the record: the walk
/// follows the CNAME, and the link shows both rows and says that they differ.
#[tokio::test]
async fn a_link_whose_servers_disagree_is_followed_and_shown() {
    let new = zones(2).await;
    new.add("a.z0.test", TYPE_CNAME, 60, Data::name("b.z1.test"));
    new.add("b.z1.test", TYPE_TXT, 60, Data::txt(&[b"new"]));
    let old = zones(2).await;
    old.add("a.z0.test", TYPE_TXT, 60, Data::txt(&[b"old"]));
    old.add("b.z1.test", TYPE_TXT, 60, Data::txt(&[b"new"]));
    let inspector = static_inspector(&[new.addr(), old.addr()]);
    let found = inspector
        .resolve(&question("a.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
    assert_eq!(found.links.len(), 2);
    let first = &found.links[0];
    assert!(!first.servers_agree());
    assert!(!found.servers_agree());
    assert_eq!(first.target, Some(name("b.z1.test")));
    assert!(matches!(first.answers[0].1, Answer::Cname(_)));
    assert_eq!(records(&first.answers[1].1), &[txt("old")]);
    let last = &found.links[1];
    assert!(last.servers_agree());
    assert_eq!(records(&last.answers[0].1), &[txt("new")]);
    assert_eq!(records(&last.answers[1].1), &[txt("new")]);

    // Two servers with two targets: the walk cannot choose.
    let other = zones(2).await;
    other.add("a.z0.test", TYPE_CNAME, 60, Data::name("c.z1.test"));
    let inspector = static_inspector(&[new.addr(), other.addr()]);
    let found = inspector
        .resolve(&question("a.z0.test", RecordType::TXT))
        .await
        .unwrap();
    assert!(matches!(found.end, ChainEnd::Conflict), "{found:?}");
    assert_eq!(found.links.len(), 1);
    assert!(!found.links[0].servers_agree());
}

#[tokio::test]
async fn one_budget_bounds_a_chain_and_a_wait() {
    // A chain of three names at a server that takes 400 ms per answer: six questions, of
    // which a budget of one second leaves room for two.
    let mock = zones(3).await;
    chain_across_zones(&mock, 2);
    mock.set_delay(Some(Duration::from_millis(400)));
    let inspector = Inspector::new(static_config(&[mock.addr()], Duration::from_secs(20))).unwrap();
    let started = Instant::now();
    let check = inspector.within(Duration::from_secs(1));
    let found = check
        .resolve(&question("c0.z0.test", RecordType::TXT))
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_secs(1), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    assert_eq!(check.remaining(), Duration::ZERO);
    // The walk did not reach the end: it stopped at a name whose row has no answer, or at a
    // name whose zone it had no time to find, and what it had is kept.
    assert!(found.links.len() < 3, "{found:?}");
    match &found.end {
        ChainEnd::Answered => {
            assert_eq!(found.answers().unwrap()[0].1, Answer::Timeout, "{found:?}");
        }
        ChainEnd::Failed { error, .. } => assert!(
            matches!(
                **error,
                InspectorError::NoNameServers {
                    cause: DiscoveryFailure::TimedOut,
                    ..
                }
            ),
            "{found:?}"
        ),
        other => panic!("{other:?}"),
    }

    // A wait whose own timeout is a minute, under a budget of a second and a half.
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"old"]));
    let inspector = static_inspector(&[mock.addr()]);
    let mut options = WaitOptions::new(Duration::from_secs(60));
    options.interval = Duration::from_secs(1);
    options.jitter_percent = 0;
    let expectations = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("new")]),
    )];
    let started = Instant::now();
    let check = inspector.within(Duration::from_millis(1500));
    let err = check
        .wait(&name(ZONE), &expectations, &options)
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(report.deadline_reached, "{report:?}");
    assert!(report.rounds >= 1 && report.rounds <= 2, "{report:?}");
    assert!(err.is_retryable());
    // Without the budget the same wait is ended by its own timeout and says so.
    options.timeout = Duration::ZERO;
    let err = inspector
        .wait(&name(ZONE), &expectations, &options)
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("{err:?}");
    };
    assert!(!report.deadline_reached);
    // In time, the wait under a budget succeeds like any other.
    mock.set(CHALLENGE, TYPE_TXT, 60, vec![Data::txt(&[b"new"])]);
    let report = inspector
        .within(Duration::from_secs(10))
        .wait(&name(ZONE), &expectations, &options)
        .await
        .unwrap();
    assert!(!report.deadline_reached);
}

/// The test stand of an application, for the calls that find the zone themselves: one stub
/// that never sets AA is the only resolver and the only server of the static list, and the
/// zone of a name, the chain and the wait send every question to it.
#[tokio::test]
async fn one_stub_serves_the_zone_of_a_name_and_a_chain_across_zones() {
    let stub = DnsMock::start(Role::Recursive).await;
    stub.add(ZONE, TYPE_SOA, 60, soa_of(ZONE));
    stub.add("validation.test", TYPE_SOA, 60, soa_of("validation.test"));
    stub.add(CHALLENGE, TYPE_CNAME, 60, Data::name("x.validation.test"));
    stub.add("x.validation.test", TYPE_TXT, 60, Data::txt(&[b"digest"]));
    let mut config = static_config(&[stub.addr()], Duration::from_secs(2));
    config.resolvers = vec![stub.addr()];
    config.accept_static_without_aa = true;
    let inspector = Inspector::new(config).unwrap();

    let found = inspector.discover_zone_of(&name(CHALLENGE)).await.unwrap();
    assert_eq!(found.zone(), &name(ZONE));
    assert_eq!(found.source(), NsSource::Static);
    assert_eq!(found.servers(), [NameServer::new(None, stub.addr())]);
    // The name is a CNAME, so its zone was found one label up.
    assert_eq!(stub.count(CHALLENGE, TYPE_SOA), 1);
    assert_eq!(stub.count(ZONE, TYPE_SOA), 1);
    stub.clear_log();

    let chain = inspector
        .resolve(&question(CHALLENGE, RecordType::TXT))
        .await
        .unwrap();
    assert!(matches!(chain.end, ChainEnd::Answered), "{chain:?}");
    assert_eq!(chain.links.len(), 2);
    assert_eq!(chain.links[0].zone(), &name(ZONE));
    assert_eq!(chain.links[1].zone(), &name("validation.test"));
    assert_eq!(chain.name(), &name("x.validation.test"));
    assert_eq!(records(&chain.answers().unwrap()[0].1), &[txt("digest")]);
    let report = inspector
        .within(Duration::from_secs(10))
        .wait_at(
            &chain.links[1].servers,
            &[Expectation::new(
                question("x.validation.test", RecordType::TXT),
                Condition::Present(vec![txt("digest")]),
            )],
            &quick(),
        )
        .await
        .unwrap();
    assert_eq!(report.source, NsSource::Static);
    // The zone of the first name (two questions) and its row, the zone of the target and its
    // row, the round of the wait: the stub received each of them, and they are all there is.
    let log = stub.log();
    assert_eq!(log.len(), 6, "{log:?}");
    assert!(log.iter().all(|query| !query.recursion_desired), "{log:?}");
    assert_eq!(stub.count(CHALLENGE, TYPE_TXT), 1);
    assert_eq!(stub.count("x.validation.test", TYPE_SOA), 1);
    assert_eq!(stub.count("x.validation.test", TYPE_TXT), 2);
}

/// With the option on, a discovery from the root that found the root unreachable is
/// remembered: the next one fails at once and says that it was not established anew.
#[tokio::test]
async fn an_unreachable_root_is_remembered_when_the_application_asks_for_it() {
    let silent = silent_socket().await;
    let mut config = root_config(&[silent.local_addr().unwrap()]);
    config.query_timeout = Duration::from_millis(300);
    config.root_unreachable_ttl = Duration::from_secs(60);
    let inspector = Inspector::new(config).unwrap();
    let remembered = |err: &InspectorError| match err {
        InspectorError::NoNameServers {
            cause, remembered, ..
        } => {
            assert_eq!(*cause, DiscoveryFailure::RootUnreachable, "{err:?}");
            *remembered
        }
        other => panic!("{other:?}"),
    };
    let err = inspector.discover(&name(ZONE)).await.unwrap_err();
    assert_eq!(remembered(&err), None);
    let started = Instant::now();
    let err = inspector
        .discover_zone_of(&name("www.example.net"))
        .await
        .unwrap_err();
    assert!(remembered(&err).is_some());
    assert!(err.is_retryable());
    assert!(started.elapsed() < Duration::from_millis(250));
    assert_eq!(
        InspectorConfig::default().root_unreachable_ttl,
        Duration::ZERO
    );
}

// ---------------------------------------------------------------------------------------------
// Additions requested for 0.4.0: an address that cannot be asked, what answered at the root, the
// character-strings of a TXT answer

/// Says on standard error why a test checks nothing on this host.
fn skipped(why: &str) {
    let _ = writeln!(std::io::stderr(), "skipped: {why}");
}

/// An IPv6 address this host has no route to, with the error kind connecting to it gives, or
/// `None` when the host can send to it (it has an IPv6 default route) or fails another way.
fn unroutable_v6() -> Option<SocketAddr> {
    use std::io::ErrorKind;
    let target: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
    let socket = match std::net::UdpSocket::bind("[::]:0") {
        Ok(socket) => socket,
        Err(err) => {
            skipped(&format!("an IPv6 socket cannot be opened here ({err})"));
            return None;
        }
    };
    match socket.connect(target) {
        Ok(()) => {
            skipped(&format!("this host has a route to {target}"));
            None
        }
        Err(err)
            if matches!(
                err.kind(),
                ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable | ErrorKind::NetworkDown
            ) =>
        {
            Some(target)
        }
        Err(err) => {
            skipped(&format!(
                "connecting to {target} fails with another error ({err})"
            ));
            None
        }
    }
}

/// Over real sockets: a question to an address the host has no route to is `Failed` by
/// default, exactly as before, and with `report_no_route` it is `NotAsked(NoRoute)`, which
/// `ignore_unaskable_name_servers` then leaves out of a wait. Needs a host without a route to
/// `2001:db8::/32` (no IPv6 default route); elsewhere it says so and checks nothing.
#[tokio::test]
async fn an_address_the_host_has_no_route_to_is_not_asked_when_the_application_says_so() {
    let Some(unroutable) = unroutable_v6() else {
        return;
    };
    let mock = authoritative().await;
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"v"]));
    let servers = [mock.addr(), unroutable];
    let expect = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("v")]),
    )];
    let mut options = WaitOptions::new(Duration::from_millis(1500));
    options.interval = Duration::from_secs(1);
    options.jitter_percent = 0;
    options.ignore_unaskable_name_servers = true;

    // The default: a failed row with the text of the network error, and no wait succeeds.
    let inspector = static_inspector(&servers);
    let rows = inspector
        .observe(&name(ZONE), &[question(CHALLENGE, RecordType::TXT)])
        .await
        .unwrap();
    assert_eq!(records(&rows[0].1[0]), &[txt("v")]);
    let Answer::Failed(detail) = &rows[1].1[0] else {
        panic!("{rows:?}");
    };
    assert!(detail.starts_with("UDP connect failed: "), "{detail}");
    let err = inspector
        .wait(&name(ZONE), &expect, &options)
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(report.no_route_ignored, 0);
    assert!(report.servers[0].satisfied && !report.servers[1].satisfied);
    assert!(matches!(report.servers[1].answers[0], Answer::Failed(_)));

    // Told apart, and left out on request.
    let mut config = static_config(&servers, Duration::from_millis(500));
    config.report_no_route = true;
    let inspector = Inspector::new(config).unwrap();
    let rows = inspector
        .observe(&name(ZONE), &[question(CHALLENGE, RecordType::TXT)])
        .await
        .unwrap();
    assert_eq!(rows[1].1, vec![Answer::NotAsked(NotAsked::NoRoute)]);
    assert_eq!(rows[1].0.not_asked, None);
    let report = inspector
        .wait(&name(ZONE), &expect, &options)
        .await
        .unwrap();
    assert_eq!(report.rounds, 1);
    assert_eq!(report.no_route_ignored, 1);
    assert_eq!(report.unaskable_ignored, 0);
    assert!(report.servers[0].satisfied);
    assert_eq!(
        report.servers[1].answers,
        vec![Answer::NotAsked(NotAsked::NoRoute)]
    );
    // The silent server stays one that is waited for.
    let silent = silent_socket().await;
    let mut config = static_config(
        &[mock.addr(), silent.local_addr().unwrap()],
        Duration::from_millis(300),
    );
    config.report_no_route = true;
    let err = Inspector::new(config)
        .unwrap()
        .wait(&name(ZONE), &expect, &options)
        .await
        .unwrap_err();
    let InspectorError::Timeout { report, .. } = &err else {
        panic!("{err:?}");
    };
    assert_eq!(report.no_route_ignored, 0);
    assert_eq!(report.servers[1].answers, vec![Answer::Timeout]);
}

fn answered_unlike_a_root(err: &InspectorError) -> (DiscoveryFailure, bool, Option<Duration>) {
    match err {
        InspectorError::NoNameServers {
            cause,
            answered_unlike_a_root,
            remembered,
            ..
        } => (*cause, *answered_unlike_a_root, *remembered),
        other => panic!("{other:?}"),
    }
}

/// The error of a root that cannot be used tells what answered at the root's address unlike
/// a root server (a resolver that answers in its place, a server with data of its own) from a
/// root address where nothing answers, and the remembered failure says the same.
#[tokio::test]
async fn the_error_tells_a_root_that_answers_unlike_one_from_a_root_that_is_silent() {
    let resolver = DnsMock::start(Role::Recursive).await;
    resolver.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    let local = DnsMock::start(Role::Authoritative).await;
    local.serve_zone(ZONE);
    local.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    for (what, root) in [("resolver", resolver.addr()), ("local", local.addr())] {
        let inspector = Inspector::new(root_config(&[root])).unwrap();
        let err = inspector.discover(&name(ZONE)).await.unwrap_err();
        assert_eq!(
            answered_unlike_a_root(&err),
            (DiscoveryFailure::RootUnreachable, true, None),
            "{what}: {err:?}"
        );
    }

    let silent = silent_socket().await;
    let mut config = root_config(&[silent.local_addr().unwrap()]);
    config.query_timeout = Duration::from_millis(300);
    let err = Inspector::new(config)
        .unwrap()
        .discover(&name(ZONE))
        .await
        .unwrap_err();
    assert_eq!(
        answered_unlike_a_root(&err),
        (DiscoveryFailure::RootUnreachable, false, None)
    );

    // Remembered: the same flag, with nothing asked.
    let mut config = root_config(&[resolver.addr()]);
    config.root_unreachable_ttl = Duration::from_secs(60);
    let inspector = Inspector::new(config).unwrap();
    inspector.discover(&name(ZONE)).await.unwrap_err();
    resolver.clear_log();
    let err = inspector.discover(&name("example.org")).await.unwrap_err();
    let (cause, unlike, remembered) = answered_unlike_a_root(&err);
    assert_eq!((cause, unlike), (DiscoveryFailure::RootUnreachable, true));
    assert!(remembered.is_some());
    assert!(resolver.log().is_empty());

    // Any other error says false.
    let err = static_inspector(&[resolver.addr()])
        .discover_zone_of(&name("nope.example.test"))
        .await
        .unwrap_err();
    assert!(!answered_unlike_a_root(&err).1, "{err:?}");
}

/// Over real sockets, discoveries from a stub root that delegates the zone straight to a server
/// whose glue the address policy refuses: every discovery asks the root its first question, and
/// the lists are those of an inspector that remembers nothing (`ns_cache_ttl` zero). (A root
/// referral below a top-level domain is not remembered at all; the unit test
/// `over_sockets_a_remembered_cut_is_used_until_the_ttl_on_the_wire` in `iterative.rs` reuses a
/// remembered cut over sockets, with servers off port 53.)
#[tokio::test]
async fn discoveries_with_remembered_delegations_ask_the_root_and_find_the_same_lists() {
    let stub = DnsMock::start(Role::Authoritative).await;
    stub.serve_zone("test");
    stub.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    stub.add("ns1.example.test", TYPE_A, 300, Data::a([127, 0, 0, 1]));
    let mut forgetting = root_config(&[stub.addr()]);
    forgetting.ns_cache_ttl = Duration::ZERO;
    let names = ["a.example.test", "b.example.test", "c.example.test"];
    let mut results = Vec::new();
    for config in [root_config(&[stub.addr()]), forgetting] {
        let inspector = Inspector::new(config).unwrap();
        stub.clear_log();
        let mut found = Vec::new();
        for each in names {
            found.push(inspector.discover_zone_of(&name(each)).await.unwrap());
        }
        let log = stub.log();
        let asked: Vec<(&str, u16)> = log
            .iter()
            .map(|query| (query.name.as_str(), query.rtype))
            .collect();
        assert_eq!(
            asked,
            vec![
                ("a.example.test.", TYPE_SOA),
                ("b.example.test.", TYPE_SOA),
                ("c.example.test.", TYPE_SOA),
            ]
        );
        for each in &found {
            assert_eq!(each.zone(), &name(ZONE));
            assert!(each.from_delegation());
            assert_eq!(
                rows(each.servers()),
                vec![row(
                    "ns1.example.test.",
                    Some("127.0.0.1:53"),
                    Some(NotAsked::AddressRefused(AddressRefusal::Loopback))
                )]
            );
        }
        results.push(found);
    }
    assert_eq!(results[0], results[1]);
}

/// Over real sockets: a root that starts answering unlike a root server after it has given a
/// delegation is `RootUnreachable`, as for an inspector that remembers nothing: no delegation
/// learned before is used in its place, and every discovery asks the root first.
#[tokio::test]
async fn a_remembered_delegation_does_not_bypass_a_root_that_stopped_answering_as_one() {
    let stub = DnsMock::start(Role::Authoritative).await;
    stub.serve_zone("test");
    stub.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    stub.add("ns1.example.test", TYPE_A, 300, Data::a([127, 0, 0, 1]));
    let mut config = root_config(&[stub.addr()]);
    config.query_timeout = Duration::from_millis(300);
    let inspector = Inspector::new(config).unwrap();
    let found = inspector
        .discover_zone_of(&name("a.example.test"))
        .await
        .unwrap();
    assert!(found.from_delegation());

    // The stub stops delegating and answers for names below the top-level domain with
    // authority itself, as a resolver with local data that intercepts the root's address.
    stub.remove(ZONE, TYPE_NS, &Data::name("ns1.example.test"));
    stub.clear_log();
    let err = inspector
        .discover_zone_of(&name("b.example.test"))
        .await
        .unwrap_err();
    assert_eq!(
        answered_unlike_a_root(&err),
        (DiscoveryFailure::RootUnreachable, true, None),
        "{err:?}"
    );
    assert_eq!(stub.log().len(), 1);

    // Silent: the same cause, and nothing answered.
    stub.add(ZONE, TYPE_NS, 300, Data::name("ns1.example.test"));
    stub.set_silent(true);
    let err = inspector
        .discover_zone_of(&name("c.example.test"))
        .await
        .unwrap_err();
    assert_eq!(
        answered_unlike_a_root(&err),
        (DiscoveryFailure::RootUnreachable, false, None),
        "{err:?}"
    );
    // Answering as a root again, the delegation is followed as before.
    stub.set_silent(false);
    let again = inspector
        .discover_zone_of(&name("d.example.test"))
        .await
        .unwrap();
    assert_eq!(again, found);
}

/// Over real sockets: a TXT answer says in which character-strings each record arrived, and
/// compares, satisfies and reads as the values alone.
#[tokio::test]
async fn a_txt_answer_shows_the_character_strings_each_record_was_served_in() {
    let mock = authoritative().await;
    let long = vec![b'a'; 300];
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"ab", b"cd"]));
    mock.add(CHALLENGE, TYPE_TXT, 60, Data::txt(&[b"x"]));
    mock.add(
        CHALLENGE,
        TYPE_TXT,
        60,
        Data::txt(&[&long[..255], &long[255..]]),
    );
    mock.add(
        ZONE,
        TYPE_MX,
        60,
        Data::Mx(10, "mx.example.test".to_owned()),
    );
    let inspector = static_inspector(&[mock.addr()]);
    let long_value = RecordData::from_wire(RecordType::TXT, &{
        let mut raw = vec![255u8];
        raw.extend_from_slice(&long[..255]);
        raw.push(45);
        raw.extend_from_slice(&long[255..]);
        raw
    })
    .unwrap();

    let answer = inspector
        .query_server(mock.addr(), &question(CHALLENGE, RecordType::TXT))
        .await;
    let Answer::Records {
        ttl,
        records,
        served_txt,
        ..
    } = &answer
    else {
        panic!("{answer:?}");
    };
    assert_eq!(records.len(), 3);
    let served: Vec<(RecordData, Vec<usize>)> = served_txt
        .iter()
        .map(|strings| (strings.value.clone(), strings.lengths.clone()))
        .collect();
    assert_eq!(
        served,
        vec![
            (txt("abcd"), vec![2, 2]),
            (txt("x"), vec![1]),
            (long_value.clone(), vec![255, 45]),
        ]
    );
    // The values are the record model's, and the answer equals one built from them alone.
    assert_eq!(
        answer,
        Answer::records(*ttl, vec![txt("abcd"), txt("x"), long_value])
    );

    // The same in the rows of a round and a wait, which compare the values alone.
    let rows = inspector
        .observe(&name(ZONE), &[question(CHALLENGE, RecordType::TXT)])
        .await
        .unwrap();
    assert_eq!(rows[0].1[0], answer);
    let expect = [Expectation::new(
        question(CHALLENGE, RecordType::TXT),
        Condition::Present(vec![txt("abcd")]),
    )];
    let report = inspector
        .wait(
            &name(ZONE),
            &expect,
            &WaitOptions::new(Duration::from_secs(1)),
        )
        .await
        .unwrap();
    let Answer::Records { served_txt, .. } = &report.servers[0].answers[0] else {
        panic!("{report:?}");
    };
    assert_eq!(served_txt.len(), 3);

    // Nothing for another type.
    let mx = inspector
        .query_server(mock.addr(), &question(ZONE, RecordType::MX))
        .await;
    assert!(
        matches!(&mx, Answer::Records { served_txt, .. } if served_txt.is_empty()),
        "{mx:?}"
    );
}
