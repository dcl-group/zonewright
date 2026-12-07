//! Values and classification (design sections 8.4 and 8.5): answer records become
//! [`RecordData`], and a [`Reply`] becomes an [`Answer`].

use std::collections::BTreeSet;

use hickory_proto::rr::RData;

use super::exchange::{Ask, Failure, Reply, ReplyRecord, TYPE_TXT, bounded, name_to_wire};
use super::{Answer, TxtStrings};
use crate::name::TargetName;
use crate::record::{RecordData, RecordType, Ttl};

/// Most CNAME links followed inside one resolver answer.
pub(crate) const MAX_ANSWER_CNAME_LINKS: usize = 8;

const NOERROR: u16 = 0;
const SERVFAIL: u16 = 2;
const NXDOMAIN: u16 = 3;
const REFUSED: u16 = 5;
const CNAME: u16 = 5;

/// Converts one answer record into canonical [`RecordData`].
///
/// For NS, CNAME, PTR, MX, SOA and SRV, whose names `hickory-proto` decodes and decompresses,
/// the fields come from the decoded message and are written back in uncompressed form. Every
/// other type, DNAME included and types the codec does not know, is read from its raw RDATA:
/// RFC 3597 section 4 forbids compressing names in the RDATA of types not defined in RFC 1035,
/// and RFC 6672 section 2.5 forbids it for the DNAME target, so a compression pointer there is a
/// syntax error and the answer is `Failed`. Both go through
/// `RecordData::from_wire`, the one definition of each canonical form. The error text never
/// quotes the data.
pub(crate) fn convert_record(data: &RData, rtype: u16, raw: &[u8]) -> Result<RecordData, String> {
    let mut wire = Vec::new();
    let rdata: &[u8] = match data {
        RData::NS(name) => {
            wire.extend_from_slice(&name_to_wire(&name.0));
            &wire
        }
        RData::CNAME(name) => {
            wire.extend_from_slice(&name_to_wire(&name.0));
            &wire
        }
        RData::PTR(name) => {
            wire.extend_from_slice(&name_to_wire(&name.0));
            &wire
        }
        RData::MX(mx) => {
            wire.extend_from_slice(&mx.preference.to_be_bytes());
            wire.extend_from_slice(&name_to_wire(&mx.exchange));
            &wire
        }
        RData::SRV(srv) => {
            wire.extend_from_slice(&srv.priority.to_be_bytes());
            wire.extend_from_slice(&srv.weight.to_be_bytes());
            wire.extend_from_slice(&srv.port.to_be_bytes());
            wire.extend_from_slice(&name_to_wire(&srv.target));
            &wire
        }
        RData::SOA(soa) => {
            wire.extend_from_slice(&name_to_wire(&soa.mname));
            wire.extend_from_slice(&name_to_wire(&soa.rname));
            wire.extend_from_slice(&soa.serial.to_be_bytes());
            // The interval fields are unsigned 32-bit on the wire; the codec keeps them as i32.
            wire.extend_from_slice(&soa.refresh.to_be_bytes());
            wire.extend_from_slice(&soa.retry.to_be_bytes());
            wire.extend_from_slice(&soa.expire.to_be_bytes());
            wire.extend_from_slice(&soa.minimum.to_be_bytes());
            &wire
        }
        _ => raw,
    };
    RecordData::from_wire(RecordType::from_code(rtype), rdata)
        .map_err(|err| bounded(&err.to_string()))
}

/// How an answer is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// A name server asked with recursion not desired: a CNAME is reported. With `require_aa`
    /// an answer without AA is [`Answer::NotAuthoritative`]; without it (a static list with
    /// `accept_static_without_aa`) such an answer is read by its content, except a referral,
    /// which stays [`Answer::NotAuthoritative`].
    Server {
        /// An answer without the AA flag satisfies nothing.
        require_aa: bool,
    },
    /// A resolver asked with recursion desired: AA is not required. With `follow`, a CNAME
    /// chain inside the answer is followed to the records of the asked type.
    Resolver {
        /// Follow a CNAME chain inside the answer.
        follow: bool,
    },
}

/// An [`Answer`], and what the public type does not tell apart in [`Answer::Failed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Classified {
    /// The answer as the public API reports it.
    pub(crate) answer: Answer,
    /// True when the answer to the question arrived and could not be read: the message
    /// ([`Failure::Unreadable`]), or the RDATA of a record the classification had to read. The
    /// answer is then [`Answer::Failed`]. False for every other failure: a timeout, a network
    /// error, a response code, an answer that was not accepted as the answer or that
    /// contradicts itself. Only the CNAME lookup reads it (design section 8.7).
    pub(crate) unreadable: bool,
    /// True when the question could not be sent at all ([`Failure::Unsendable`]): the answer
    /// is then [`Answer::Failed`] with the text of a network failure. Read by the rounds, which
    /// report it as [`NotAsked::NoRoute`](super::NotAsked::NoRoute) when
    /// [`InspectorConfig::report_no_route`](super::InspectorConfig::report_no_route) is on.
    pub(crate) unsendable: bool,
}

impl Classified {
    /// An answer that was read, or a failure other than an unreadable answer.
    pub(crate) fn of(answer: Answer) -> Classified {
        Classified {
            answer,
            unreadable: false,
            unsendable: false,
        }
    }

    /// An answer that arrived and could not be read, for this reason.
    fn unreadable(detail: String) -> Classified {
        Classified {
            answer: Answer::Failed(detail),
            unreadable: true,
            unsendable: false,
        }
    }
}

/// Maps the outcome of one exchange to an [`Answer`], noting an answer that could not be read.
/// The reply is handed back when there was one.
pub(crate) fn classify(
    outcome: Result<Reply, Failure>,
    ask: &Ask,
    mode: Mode,
) -> (Classified, Option<Reply>) {
    let classified = match &outcome {
        Ok(reply) => classify_reply(reply, ask, mode),
        Err(Failure::Timeout) => Classified::of(Answer::Timeout),
        Err(Failure::Network(detail) | Failure::Other(detail)) => {
            Classified::of(Answer::Failed(detail.clone()))
        }
        Err(Failure::Unsendable(detail)) => Classified {
            unsendable: true,
            ..Classified::of(Answer::Failed(detail.clone()))
        },
        Err(Failure::Unreadable(detail)) => Classified::unreadable(detail.clone()),
    };
    (classified, outcome.ok())
}

fn classify_reply(reply: &Reply, ask: &Ask, mode: Mode) -> Classified {
    let failed = |detail: String| Classified::of(Answer::Failed(detail));
    match reply.rcode {
        NOERROR | NXDOMAIN => {}
        REFUSED => return Classified::of(Answer::Refused),
        SERVFAIL => return Classified::of(Answer::ServFail),
        other => return failed(format!("response code {other}")),
    }
    if let Mode::Server { require_aa } = mode
        && !reply.authoritative
        // Without AA a referral and a negative answer of RFC 2308 type 3 or 4 look the same;
        // neither may read as absence (design section 8.4).
        && (require_aa || reply.referral)
    {
        return Classified::of(Answer::NotAuthoritative);
    }
    // A recursive resolver asked with recursion desired answers the question or says that there
    // is nothing; a referral (no answer, NS and no SOA in the authority section, no AA) means
    // that it did not recurse, and it must not read as absence (RFC 2308 sections 2.1 and
    // 2.2.1). A failure of that resolver, so the caller asks the next one (design section 8.4).
    if let Mode::Resolver { .. } = mode
        && !reply.authoritative
        && reply.referral
    {
        return failed("the resolver answered with a referral instead of recursing".to_owned());
    }
    let follow = matches!(mode, Mode::Resolver { follow: true });
    let mut current: Vec<u8> = ask.name.clone();
    let mut seen: Vec<Vec<u8>> = vec![current.clone()];
    loop {
        let records: Vec<&ReplyRecord> = reply
            .records
            .iter()
            .filter(|record| record.owner == current && record.rtype == ask.rtype)
            .collect();
        if !records.is_empty() {
            // RFC 6604: the response code describes the last name of a chain, and that name
            // cannot both have this rrset and not exist. Neither reading is safe: reported as
            // a failure, which satisfies no condition (absence included).
            if reply.rcode == NXDOMAIN {
                return failed(
                    "an NXDOMAIN answer holds records of the asked type for the name".to_owned(),
                );
            }
            return rrset(&records);
        }
        // An NXDOMAIN from a name server for a name that is itself a CNAME is reported as that
        // CNAME, below (RFC 6604).
        if ask.rtype == CNAME {
            break;
        }
        let target = match cname_at(reply, &current) {
            Ok(Some(target)) => target,
            Ok(None) => break,
            Err(flawed) => return flawed,
        };
        if !follow {
            return Classified::of(Answer::Cname(target));
        }
        if seen.len() > MAX_ANSWER_CNAME_LINKS {
            return failed(format!(
                "the CNAME chain in the answer is longer than {MAX_ANSWER_CNAME_LINKS} links"
            ));
        }
        current = target.wire().to_vec();
        if seen.contains(&current) {
            return failed("the CNAME chain in the answer loops".to_owned());
        }
        seen.push(current.clone());
    }
    Classified::of(if reply.rcode == NXDOMAIN {
        Answer::NxDomain
    } else {
        Answer::NoData
    })
}

/// The target of the CNAME owned by `owner`, if the answer has one. The error is the
/// classification of an answer whose CNAME cannot be used: unreadable when the RDATA of the
/// record is malformed, a failure when the answer holds more than one distinct target.
///
/// For a CNAME the unreadable case is a defense the transport does not reach today: the DNS
/// library refuses a whole message that holds a CNAME record with malformed RDATA, and the
/// answer is unreadable at the level of the message (`Failure::Unreadable` in `exchange.rs`)
/// before a record is looked at. A record with its data marked malformed arrives here only for
/// the types whose RDATA the library keeps undecoded. The case stays, like the parse of the
/// target below it, so that the lookup still ends if the library ever passes such a record on.
fn cname_at(reply: &Reply, owner: &[u8]) -> Result<Option<TargetName>, Classified> {
    let mut found: Option<TargetName> = None;
    for record in reply
        .records
        .iter()
        .filter(|record| record.owner == owner && record.rtype == CNAME)
    {
        let data = record
            .data
            .as_ref()
            .map_err(|detail| Classified::unreadable(detail.clone()))?;
        let target = TargetName::parse(data.as_str())
            .map_err(|_| Classified::unreadable("a CNAME target could not be read".to_owned()))?;
        match &found {
            Some(existing) if *existing != target => {
                return Err(Classified::of(Answer::Failed(
                    "the answer holds more than one CNAME for the name".to_owned(),
                )));
            }
            _ => found = Some(target),
        }
    }
    Ok(found)
}

/// The rrset of the matching records: values deduplicated and sorted, the smallest TTL. A
/// record whose RDATA is malformed for its type makes the answer unreadable. For TXT, the
/// character-strings of every record as served, in the order received.
fn rrset(records: &[&ReplyRecord]) -> Classified {
    let mut values: BTreeSet<RecordData> = BTreeSet::new();
    let mut served_txt = Vec::new();
    let mut ttl = u32::MAX;
    for record in records {
        match &record.data {
            Ok(data) => {
                values.insert(data.clone());
                if record.rtype == TYPE_TXT {
                    served_txt.push(TxtStrings {
                        value: data.clone(),
                        lengths: record.txt_strings.clone(),
                    });
                }
            }
            Err(detail) => return Classified::unreadable(detail.clone()),
        }
        // RFC 2181 section 8: a TTL with the most significant bit set is treated as zero. Each
        // record's TTL is mapped before the minimum is taken.
        let secs = if record.ttl > Ttl::MAX.as_secs() {
            0
        } else {
            record.ttl
        };
        ttl = ttl.min(secs);
    }
    let ttl = match Ttl::from_secs(ttl) {
        Ok(ttl) => ttl,
        Err(err) => return Classified::unreadable(bounded(&err.to_string())),
    };
    Classified::of(Answer::Records {
        ttl,
        records: values.into_iter().collect(),
        served_txt,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspector::testing::{data, rec, reply, wire};

    /// The public answer of a classification; the tests of the flag call [`super::classify`].
    fn classify(outcome: Result<Reply, Failure>, ask: &Ask, mode: Mode) -> Answer {
        super::classify(outcome, ask, mode).0.answer
    }

    fn ask(name: &str, rtype: RecordType) -> Ask {
        Ask {
            name: wire(name),
            rtype: rtype.code().unwrap(),
            recursion: false,
        }
    }

    const SERVER: Mode = Mode::Server { require_aa: true };
    const UNFLAGGED: Mode = Mode::Server { require_aa: false };
    const RESOLVER: Mode = Mode::Resolver { follow: true };

    fn referral(rcode: u16) -> Reply {
        let mut r = reply(rcode, false, vec![]);
        r.referral = true;
        r
    }

    #[test]
    fn without_required_aa_an_answer_is_read_by_its_content_but_a_referral_is_not() {
        let q = ask("a.example.org", RecordType::TXT);
        let txt = rec("a.example.org", RecordType::TXT, 60, "\"v\"");
        let cname = rec("a.example.org", RecordType::CNAME, 60, "b.example.net.");
        let c = |r: Reply, m| classify(Ok(r), &q, m);
        assert_eq!(
            c(reply(0, false, vec![txt.clone()]), UNFLAGGED),
            Answer::records(
                Ttl::from_secs(60).unwrap(),
                vec![data(RecordType::TXT, "\"v\"")]
            )
        );
        assert_eq!(c(reply(0, false, vec![]), UNFLAGGED), Answer::NoData);
        assert_eq!(c(reply(3, false, vec![]), UNFLAGGED), Answer::NxDomain);
        assert_eq!(
            c(reply(0, false, vec![cname]), UNFLAGGED),
            Answer::Cname(TargetName::parse("b.example.net.").unwrap())
        );
        // The contradiction rule and the response codes stay.
        assert!(matches!(
            c(reply(3, false, vec![txt.clone()]), UNFLAGGED),
            Answer::Failed(_)
        ));
        assert_eq!(c(reply(5, false, vec![]), UNFLAGGED), Answer::Refused);
        assert_eq!(c(reply(2, false, vec![]), UNFLAGGED), Answer::ServFail);
        // A referral is never absence, whatever its response code.
        assert_eq!(c(referral(0), UNFLAGGED), Answer::NotAuthoritative);
        assert_eq!(c(referral(3), UNFLAGGED), Answer::NotAuthoritative);
        assert_eq!(c(referral(0), SERVER), Answer::NotAuthoritative);
        // With AA set the referral shape changes nothing: unchanged behavior.
        let mut flagged = referral(0);
        flagged.authoritative = true;
        assert_eq!(c(flagged.clone(), SERVER), Answer::NoData);
        assert_eq!(c(flagged, UNFLAGGED), Answer::NoData);
        // A resolver that answers with a referral did not recurse: a failure of that resolver,
        // never absence, whatever the response code, and for the CNAME lookup too.
        for mode in [RESOLVER, Mode::Resolver { follow: false }] {
            for rcode in [0, 3] {
                assert!(
                    matches!(c(referral(rcode), mode), Answer::Failed(_)),
                    "{rcode}"
                );
            }
        }
        let mut flagged = referral(0);
        flagged.authoritative = true;
        assert_eq!(c(flagged, RESOLVER), Answer::NoData);
        // With AA required nothing without AA counts.
        assert_eq!(
            c(reply(0, false, vec![txt]), SERVER),
            Answer::NotAuthoritative
        );
    }

    #[test]
    fn response_codes_and_the_aa_flag_come_first() {
        let q = ask("a.example.org", RecordType::TXT);
        let txt = rec("a.example.org", RecordType::TXT, 60, "\"v\"");
        let c = |r: Reply, m| classify(Ok(r), &q, m);
        assert_eq!(c(reply(5, true, vec![]), SERVER), Answer::Refused);
        assert_eq!(c(reply(2, true, vec![]), SERVER), Answer::ServFail);
        assert_eq!(
            c(reply(4, true, vec![]), SERVER),
            Answer::Failed("response code 4".into())
        );
        assert_eq!(
            c(reply(0, false, vec![txt.clone()]), SERVER),
            Answer::NotAuthoritative
        );
        assert_eq!(c(reply(3, false, vec![]), SERVER), Answer::NotAuthoritative);
        assert_eq!(c(reply(3, true, vec![]), SERVER), Answer::NxDomain);
        // A resolver needs no AA.
        assert!(matches!(
            c(reply(0, false, vec![txt]), RESOLVER),
            Answer::Records { .. }
        ));
        assert_eq!(classify(Err(Failure::Timeout), &q, SERVER), Answer::Timeout);
        assert_eq!(
            classify(Err(Failure::Network("x".into())), &q, SERVER),
            Answer::Failed("x".into())
        );
    }

    #[test]
    fn records_are_the_asked_type_at_the_asked_name_deduplicated_with_the_smallest_ttl() {
        let q = ask("a.example.org", RecordType::TXT);
        let records = vec![
            rec("a.example.org", RecordType::TXT, 300, "\"b\""),
            rec("A.EXAMPLE.ORG", RecordType::TXT, 60, "\"a\"").clone(),
            rec("a.example.org", RecordType::TXT, 120, "\"b\""),
            rec("other.example.org", RecordType::TXT, 1, "\"smuggled\""),
            rec("a.example.org", RecordType::A, 1, "192.0.2.1"),
        ];
        let mut records = records;
        // Owners arrive lowercased from the transport; emulate that for the uppercase one.
        records[1].owner = wire("a.example.org");
        let answer = classify(Ok(reply(0, true, records)), &q, SERVER);
        assert_eq!(
            answer,
            Answer::records(
                Ttl::from_secs(60).unwrap(),
                vec![
                    data(RecordType::TXT, "\"a\""),
                    data(RecordType::TXT, "\"b\"")
                ]
            )
        );
    }

    #[test]
    fn a_ttl_with_the_high_bit_set_is_zero() {
        let q = ask("a.example.org", RecordType::A);
        let mut r = rec("a.example.org", RecordType::A, 0, "192.0.2.1");
        r.ttl = 0x8000_0000;
        let answer = classify(Ok(reply(0, true, vec![r])), &q, SERVER);
        assert!(matches!(answer, Answer::Records { ttl, .. } if ttl.as_secs() == 0));
        // The rule applies to each record before the smallest TTL is taken, in any order.
        let two = |first: u32, second: u32| {
            vec![
                rec("a.example.org", RecordType::A, first, "192.0.2.1"),
                rec("a.example.org", RecordType::A, second, "192.0.2.2"),
            ]
        };
        for (first, second) in [
            (0x8000_0000, 60),
            (60, 0x8000_0000),
            (0xFFFF_FFFF, 0x7FFF_FFFF),
            (0x7FFF_FFFF, 0xFFFF_FFFF),
        ] {
            let answer = classify(Ok(reply(0, true, two(first, second))), &q, SERVER);
            assert!(
                matches!(answer, Answer::Records { ttl, .. } if ttl.as_secs() == 0),
                "{first:#x} {second:#x}: {answer:?}"
            );
        }
    }

    #[test]
    fn a_name_server_reports_a_cname_and_nodata() {
        let q = ask("a.example.org", RecordType::TXT);
        let cname = rec("a.example.org", RecordType::CNAME, 60, "b.example.net.");
        let target = TargetName::parse("b.example.net.").unwrap();
        assert_eq!(
            classify(Ok(reply(0, true, vec![cname.clone()])), &q, SERVER),
            Answer::Cname(target.clone())
        );
        // RFC 6604: NXDOMAIN after a CNAME describes the target; the name is a CNAME.
        assert_eq!(
            classify(Ok(reply(3, true, vec![cname.clone()])), &q, SERVER),
            Answer::Cname(target)
        );
        // Asking for the CNAME itself gives the record.
        let q_cname = ask("a.example.org", RecordType::CNAME);
        assert!(matches!(
            classify(Ok(reply(0, true, vec![cname])), &q_cname, SERVER),
            Answer::Records { .. }
        ));
        assert_eq!(
            classify(Ok(reply(0, true, vec![])), &q, SERVER),
            Answer::NoData
        );
        // NXDOMAIN with records of the asked type at the asked name is contradictory: a
        // failure, not absence, from a server and from a resolver (also at the end of a chain).
        let txt = rec("a.example.org", RecordType::TXT, 60, "\"v\"");
        for mode in [SERVER, RESOLVER] {
            assert!(
                matches!(
                    classify(Ok(reply(3, true, vec![txt.clone()])), &q, mode),
                    Answer::Failed(detail) if detail.contains("NXDOMAIN")
                ),
                "{mode:?}"
            );
        }
        let chained = vec![
            rec("a.example.org", RecordType::CNAME, 60, "b.example.net."),
            rec("b.example.net", RecordType::TXT, 60, "\"v\""),
        ];
        assert!(matches!(
            classify(Ok(reply(3, false, chained)), &q, RESOLVER),
            Answer::Failed(_)
        ));
        // Asking for the CNAME itself with NXDOMAIN is contradictory too.
        let cname_nx = rec("a.example.org", RecordType::CNAME, 60, "b.example.net.");
        assert!(matches!(
            classify(Ok(reply(3, true, vec![cname_nx])), &q_cname, SERVER),
            Answer::Failed(_)
        ));
        // A CNAME at another owner is ignored.
        let foreign = rec("x.example.org", RecordType::CNAME, 60, "b.example.net.");
        assert_eq!(
            classify(Ok(reply(0, true, vec![foreign])), &q, SERVER),
            Answer::NoData
        );
    }

    #[test]
    fn only_malformed_records_that_matter_fail_the_answer() {
        let q = ask("a.example.org", RecordType::TXT);
        let bad = |owner: &str, rtype: RecordType| ReplyRecord {
            owner: wire(owner),
            rtype: rtype.code().unwrap(),
            ttl: 60,
            data: Err("invalid record data: broken".into()),
            txt_strings: Vec::new(),
        };
        let good = rec("a.example.org", RecordType::TXT, 60, "\"v\"");
        let answer = classify(
            Ok(reply(
                0,
                true,
                vec![good.clone(), bad("b.example.org", RecordType::TXT)],
            )),
            &q,
            SERVER,
        );
        assert!(matches!(answer, Answer::Records { .. }));
        let answer = classify(
            Ok(reply(
                0,
                true,
                vec![good, bad("a.example.org", RecordType::TXT)],
            )),
            &q,
            SERVER,
        );
        assert_eq!(answer, Answer::Failed("invalid record data: broken".into()));
    }

    /// The flag the CNAME lookup reads: set for an answer that arrived and could not be read,
    /// and for nothing else that ends in `Failed`.
    #[test]
    fn only_an_answer_that_arrived_and_could_not_be_read_is_unreadable() {
        let lookup = Mode::Resolver { follow: false };
        let q = ask("a.example.org", RecordType::CNAME);
        let good = rec("a.example.org", RecordType::CNAME, 60, "b.example.net.");
        let bad = |owner: &str| ReplyRecord {
            owner: wire(owner),
            rtype: CNAME,
            ttl: 60,
            data: Err("invalid record data: broken".into()),
            txt_strings: Vec::new(),
        };

        // The message itself.
        let read = super::classify(
            Err(Failure::Unreadable(
                "the answer could not be decoded".into(),
            )),
            &q,
            lookup,
        )
        .0;
        assert_eq!(
            read.answer,
            Answer::Failed("the answer could not be decoded".into())
        );
        assert!(read.unreadable);
        // The data of a record the answer is read from, also next to one that can be read.
        for records in [
            vec![bad("a.example.org")],
            vec![good.clone(), bad("a.example.org")],
        ] {
            let read = super::classify(Ok(reply(0, false, records)), &q, lookup).0;
            assert_eq!(
                read.answer,
                Answer::Failed("invalid record data: broken".into())
            );
            assert!(read.unreadable);
        }
        // The CNAME that stands in the way of another question.
        let txt = ask("a.example.org", RecordType::TXT);
        for mode in [SERVER, RESOLVER, lookup] {
            let read =
                super::classify(Ok(reply(0, true, vec![bad("a.example.org")])), &txt, mode).0;
            assert!(matches!(read.answer, Answer::Failed(_)), "{mode:?}");
            assert!(read.unreadable, "{mode:?}");
        }

        // Everything else is a failure, or an answer.
        let two = vec![
            good.clone(),
            rec("a.example.org", RecordType::CNAME, 60, "c.example.net."),
        ];
        let others: Vec<(Result<Reply, Failure>, &Ask)> = vec![
            (Err(Failure::Timeout), &q),
            (Err(Failure::Network("TCP connect failed".into())), &q),
            (
                Err(Failure::Other("the TCP answer is truncated".into())),
                &q,
            ),
            (Ok(reply(2, false, vec![])), &q),
            (Ok(reply(5, false, vec![])), &q),
            (Ok(reply(4, false, vec![])), &q),
            // A contradiction is not an answer that cannot be read.
            (Ok(reply(3, false, vec![good.clone()])), &q),
            (Ok(reply(0, false, two)), &txt),
            // A malformed record the classification does not look at.
            (Ok(reply(0, false, vec![bad("other.example.org")])), &q),
            (Ok(reply(0, false, vec![good])), &q),
            (Ok(reply(0, false, vec![])), &q),
            (Ok(reply(3, false, vec![])), &q),
        ];
        for (outcome, question) in others {
            let read = super::classify(outcome.clone(), question, lookup).0;
            assert!(!read.unreadable, "{outcome:?}: {read:?}");
        }
    }

    #[test]
    fn a_resolver_answer_is_followed_through_its_cname_chain() {
        let q = ask("a.example.org", RecordType::TXT);
        let records = vec![
            rec("c.example.net", RecordType::TXT, 30, "\"end\""),
            rec("a.example.org", RecordType::CNAME, 60, "b.example.net."),
            rec("b.example.net", RecordType::CNAME, 60, "c.example.net."),
        ];
        assert_eq!(
            classify(Ok(reply(0, false, records.clone())), &q, RESOLVER),
            Answer::records(
                Ttl::from_secs(30).unwrap(),
                vec![data(RecordType::TXT, "\"end\"")]
            )
        );
        // Without following, the first link is the answer.
        assert_eq!(
            classify(
                Ok(reply(0, false, records)),
                &q,
                Mode::Resolver { follow: false }
            ),
            Answer::Cname(TargetName::parse("b.example.net.").unwrap())
        );
        // A chain that ends without data.
        let records = vec![rec(
            "a.example.org",
            RecordType::CNAME,
            60,
            "b.example.net.",
        )];
        assert_eq!(
            classify(Ok(reply(0, false, records.clone())), &q, RESOLVER),
            Answer::NoData
        );
        assert_eq!(
            classify(Ok(reply(3, false, records)), &q, RESOLVER),
            Answer::NxDomain
        );
    }

    fn chain(links: usize) -> Vec<ReplyRecord> {
        let mut records = Vec::new();
        for i in 0..links {
            let owner = if i == 0 {
                "start.example.org".to_owned()
            } else {
                format!("n{i}.example.org")
            };
            records.push(rec(
                &owner,
                RecordType::CNAME,
                60,
                &format!("n{}.example.org.", i + 1),
            ));
        }
        records.push(rec(
            &format!("n{links}.example.org"),
            RecordType::A,
            60,
            "192.0.2.9",
        ));
        records
    }

    #[test]
    fn a_chain_inside_an_answer_is_bounded_and_loops_are_refused() {
        let q = ask("start.example.org", RecordType::A);
        assert!(matches!(
            classify(Ok(reply(0, false, chain(8))), &q, RESOLVER),
            Answer::Records { .. }
        ));
        assert!(matches!(
            classify(Ok(reply(0, false, chain(9))), &q, RESOLVER),
            Answer::Failed(detail) if detail.contains("longer than 8")
        ));
        let looping = vec![
            rec("start.example.org", RecordType::CNAME, 60, "b.example.org."),
            rec("b.example.org", RecordType::CNAME, 60, "start.example.org."),
        ];
        assert!(matches!(
            classify(Ok(reply(0, false, looping)), &q, RESOLVER),
            Answer::Failed(detail) if detail.contains("loops")
        ));
        let two = vec![
            rec("start.example.org", RecordType::CNAME, 60, "b.example.org."),
            rec("start.example.org", RecordType::CNAME, 60, "c.example.org."),
        ];
        assert!(matches!(
            classify(Ok(reply(0, false, two)), &q, RESOLVER),
            Answer::Failed(_)
        ));
    }

    #[test]
    fn compressed_name_types_are_rebuilt_from_decoded_fields() {
        use hickory_proto::rr::Name;
        use hickory_proto::rr::rdata::{MX, SOA, SRV};
        let name = |s: &str| Name::from_ascii(s).unwrap();
        let mx = RData::MX(MX::new(10, name("Mail.Example.ORG.")));
        assert_eq!(
            convert_record(&mx, 15, &[0xc0, 0x0c]).unwrap(),
            data(RecordType::MX, "10 mail.example.org.")
        );
        let srv = RData::SRV(SRV::new(0, 5, 443, name("t.example.org.")));
        assert_eq!(
            convert_record(&srv, 33, &[]).unwrap(),
            data(RecordType::SRV, "0 5 443 t.example.org.")
        );
        let soa = RData::SOA(SOA::new(
            name("ns.example.org."),
            name("host.example.org."),
            7,
            -1,
            2,
            3,
            4,
        ));
        assert_eq!(
            convert_record(&soa, 6, &[]).unwrap(),
            data(
                RecordType::SOA,
                "ns.example.org. host.example.org. 7 4294967295 2 3 4"
            )
        );
        // Everything else goes through the raw RDATA.
        let raw = [192u8, 0, 2, 1];
        let a = RData::A(hickory_proto::rr::rdata::A::new(10, 0, 0, 1));
        assert_eq!(
            convert_record(&a, 1, &raw).unwrap(),
            data(RecordType::A, "192.0.2.1")
        );
        assert!(convert_record(&a, 1, &[1, 2, 3]).is_err());
    }

    #[test]
    fn a_dname_is_read_from_its_raw_rdata_and_a_compressed_target_is_an_error() {
        use hickory_proto::rr::RecordType as Codec;
        use hickory_proto::rr::rdata::NULL;
        // `hickory-proto` 0.26.3 has no DNAME data variant: `RData::read` falls through to
        // `RData::Unknown` with the RDATA kept as `NULL` (src/rr/record_data.rs).
        let target = wire("t.example.org");
        let dname = RData::Unknown {
            code: Codec::DNAME,
            rdata: NULL::with(target.clone()),
        };
        assert_eq!(
            convert_record(&dname, 39, &target).unwrap(),
            data(RecordType::DNAME, "t.example.org.")
        );
        // RFC 6672 section 2.5: the target is never compressed; a pointer is malformed.
        let pointer = [0xc0u8, 0x0c];
        let compressed = RData::Unknown {
            code: Codec::DNAME,
            rdata: NULL::with(pointer.to_vec()),
        };
        assert!(convert_record(&compressed, 39, &pointer).is_err());
    }

    /// Design section 8.5: a TXT answer says how every record was served, and two answers that
    /// differ only in that are equal; the values are the record model's either way.
    #[test]
    fn a_txt_answer_says_in_which_strings_each_record_was_served() {
        use crate::inspector::TxtStrings;
        use crate::inspector::testing::txt_in;
        let q = ask("a.example.org", RecordType::TXT);
        let served = vec![
            txt_in("a.example.org", 60, &["ab", "cd"]),
            rec("a.example.org", RecordType::TXT, 60, "\"x\""),
            txt_in("a.example.org", 60, &["abcd"]),
            txt_in("a.example.org", 60, &["", "x"]),
        ];
        let answer = classify(Ok(reply(0, true, served)), &q, SERVER);
        let abcd = data(RecordType::TXT, "\"abcd\"");
        let x = data(RecordType::TXT, "\"x\"");
        let strings = |value: &RecordData, lengths: &[usize]| TxtStrings {
            value: value.clone(),
            lengths: lengths.to_vec(),
        };
        let Answer::Records {
            records,
            served_txt,
            ..
        } = &answer
        else {
            panic!("{answer:?}");
        };
        // One value per distinct data, whatever the strings.
        assert_eq!(records, &[abcd.clone(), x.clone()]);
        assert_eq!(
            served_txt,
            &[
                strings(&abcd, &[2, 2]),
                strings(&x, &[1]),
                strings(&abcd, &[4]),
                strings(&x, &[0, 1]),
            ]
        );
        // Equal to the answer built from the values alone, and to the same values served in
        // other strings.
        let ttl = Ttl::from_secs(60).unwrap();
        assert_eq!(answer, Answer::records(ttl, vec![x.clone(), abcd.clone()]));
        let whole = classify(
            Ok(reply(
                0,
                true,
                vec![
                    txt_in("a.example.org", 60, &["abcd"]),
                    txt_in("a.example.org", 60, &["x"]),
                ],
            )),
            &q,
            SERVER,
        );
        assert_eq!(answer, whole);
        assert!(matches!(
            Answer::records(ttl, vec![x]),
            Answer::Records { served_txt, .. } if served_txt.is_empty()
        ));
        // Other answers do not equal it.
        assert_ne!(answer, Answer::NoData);
        assert_ne!(answer, Answer::records(ttl, vec![abcd]));

        // Nothing for another type, and the same for a resolver's answer after a CNAME.
        let a = classify(
            Ok(reply(
                0,
                true,
                vec![rec("a.example.org", RecordType::A, 60, "192.0.2.1")],
            )),
            &ask("a.example.org", RecordType::A),
            SERVER,
        );
        assert!(matches!(a, Answer::Records { served_txt, .. } if served_txt.is_empty()));
        let followed = classify(
            Ok(reply(
                0,
                false,
                vec![
                    rec("a.example.org", RecordType::CNAME, 60, "b.example.net."),
                    txt_in("b.example.net", 60, &["a", "bcd"]),
                ],
            )),
            &q,
            RESOLVER,
        );
        let Answer::Records { served_txt, .. } = &followed else {
            panic!("{followed:?}");
        };
        assert_eq!(
            served_txt,
            &[strings(&data(RecordType::TXT, "\"abcd\""), &[1, 3])]
        );
    }

    /// The flag the rounds read: set for a question that could not be sent, whose answer is
    /// the `Failed` a network error gives.
    #[test]
    fn a_question_that_could_not_be_sent_is_failed_and_flagged() {
        let q = ask("a.example.org", RecordType::TXT);
        let text = "UDP connect failed: network unreachable";
        let unsendable = super::classify(Err(Failure::Unsendable(text.into())), &q, SERVER).0;
        assert_eq!(unsendable.answer, Answer::Failed(text.into()));
        assert!(unsendable.unsendable);
        assert!(!unsendable.unreadable);
        let network = super::classify(Err(Failure::Network(text.into())), &q, SERVER).0;
        assert_eq!(network.answer, unsendable.answer);
        assert!(!network.unsendable);
    }
}
