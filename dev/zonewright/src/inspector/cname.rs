//! CNAME lookup by quorum over the resolvers (design section 8.7).

use std::net::SocketAddr;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;

use super::answer::{Classified, Mode};
use super::exchange::{Ask, Transport};
use super::{Answer, Engine, Inspector, Until};
use crate::dns01::{CnameLookup, LookupError};
use crate::name::{DomainName, TargetName};
use crate::record::RecordType;

/// Agreeing resolvers needed for a CNAME answer, or all of them when fewer are configured.
pub(crate) const CNAME_QUORUM: usize = 2;

impl CnameLookup for Inspector {
    /// Asks every resolver for the CNAME of `name` at the same time and counts their answers in
    /// the order of [`InspectorConfig::resolvers`](super::InspectorConfig::resolvers), whatever
    /// order they arrive in, until two agree (or all have answered, if fewer than two are
    /// configured). A negative answer is a vote for "no CNAME"; timeouts and failures are not
    /// votes; two different votes are an error at once. A target that is not a valid owner name
    /// is an error.
    ///
    /// An answer that cannot be read, or that holds two targets, is an error that names the
    /// resolver when it is counted, not a missing vote: the other resolvers do not outvote it.
    /// An answer that cannot be read is a message the resolver sent for the question that does
    /// not decode, a UDP answer over 4096 octets, or a CNAME record of the name whose data is
    /// malformed. No vote, and no error by itself, is a resolver that sends nothing in time,
    /// that cannot be reached, that answers with a response code other than `NOERROR` and
    /// `NXDOMAIN`, or whose answer over TCP is truncated or belongs to another question.
    ///
    /// The result is the one that asking the resolvers one after another in that order would
    /// give, so it does not depend on which resolver is fastest: the lookup returns as soon as
    /// the resolvers that decide it have answered or failed, and the questions still under way
    /// are dropped. It takes at most one
    /// [`query_timeout`](super::InspectorConfig::query_timeout), however many resolvers do not
    /// answer.
    async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
        self.engine.cname(name).await
    }
}

/// What one resolver said about the CNAME of a name.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Said {
    /// A usable answer: the target, or `None` for "no CNAME".
    Vote(Option<TargetName>),
    /// No vote: a timeout, a network failure, a response code that refuses or fails the
    /// question, or an answer the transport did not accept as the answer (over TCP: truncated,
    /// or not for the question).
    Nothing,
    /// An answer that cannot be read or holds two targets. It ends the lookup when it is
    /// counted: such an answer can be a sign of tampering, and where a challenge is published
    /// is decided on nothing less than clean answers (design sections 8.7 and 13.3).
    Unusable(&'static str),
}

/// What the error says of a resolver whose answer arrived and could not be read.
const UNREADABLE: &str = "returned an answer that could not be read";

/// Reads one resolver's answer.
fn said(classified: Classified) -> Said {
    if classified.unreadable {
        return Said::Unusable(UNREADABLE);
    }
    match classified.answer {
        // The classification keeps only CNAME records owned by the asked name.
        Answer::Records { records, .. } => {
            let mut target: Option<TargetName> = None;
            for data in &records {
                // Not reached: the data of a CNAME record is a name read from the wire, and
                // every such name has a text form (design section 8.5).
                let Ok(parsed) = TargetName::parse(data.as_str()) else {
                    return Said::Unusable(UNREADABLE);
                };
                if target.as_ref().is_some_and(|known| *known != parsed) {
                    return Said::Unusable("returned more than one CNAME target");
                }
                target = Some(parsed);
            }
            Said::Vote(target)
        }
        Answer::NoData | Answer::NxDomain => Said::Vote(None),
        _ => Said::Nothing,
    }
}

/// The result the answers known so far determine, or `None` while it depends on a resolver
/// that has not answered yet.
///
/// The answers are counted in the order of the configuration, not of arrival: a resolver is
/// counted only once every resolver before it is known. Going down the list, a resolver without
/// a vote is passed over, an unusable answer ends the lookup, the second vote that agrees with
/// the first completes the quorum, and a vote that differs ends the lookup. What the resolvers
/// behind the deciding one said, or would say, changes nothing, so the result is the same for
/// every order of arrival, and it is the result of asking the resolvers one after another.
fn verdict(
    resolvers: &[SocketAddr],
    known: &[Option<Said>],
    needed: usize,
) -> Option<Result<Option<TargetName>, LookupError>> {
    let mut agreed: Option<&Option<TargetName>> = None;
    let mut votes = 0usize;
    for (resolver, said) in resolvers.iter().zip(known) {
        match said.as_ref()? {
            Said::Nothing => {}
            Said::Unusable(what) => {
                return Some(Err(LookupError::new(format!("{resolver} {what}"))));
            }
            Said::Vote(vote) => {
                if agreed.is_some_and(|earlier| earlier != vote) {
                    return Some(Err(LookupError::new(
                        "the resolvers disagree about the CNAME",
                    )));
                }
                agreed = Some(vote);
                votes += 1;
                if votes >= needed {
                    return Some(Ok(vote.clone()));
                }
            }
        }
    }
    Some(Err(LookupError::new(format!(
        "{votes} of {needed} required resolvers answered ({} configured)",
        resolvers.len()
    ))))
}

impl<T: Transport> Engine<T> {
    pub(crate) async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
        self.cname_until(name, None).await
    }

    /// The lookup, ended by `until`: a resolver without an answer by then gave no vote.
    pub(crate) async fn cname_until(
        &self,
        name: &DomainName,
        until: Until,
    ) -> Result<Option<DomainName>, LookupError> {
        let ask = Ask {
            name: TargetName::from(name).wire().to_vec(),
            rtype: RecordType::CNAME.code().unwrap_or(5),
            recursion: true,
        };
        let ask = &ask;
        let resolvers = self.config.resolvers.as_slice();
        let needed = resolvers.len().min(CNAME_QUORUM);
        if needed == 0 {
            return Err(LookupError::new("no resolvers are configured"));
        }
        // Every resolver at once, at most 16 questions; each is bounded by the query timeout,
        // and those still under way when the result is known are dropped with this stream.
        let mut pending = FuturesUnordered::new();
        for (position, resolver) in resolvers.iter().enumerate() {
            pending.push(async move {
                let classified = self
                    .ask_classified(*resolver, ask, Mode::Resolver { follow: false }, until)
                    .await;
                (position, said(classified))
            });
        }
        let mut known: Vec<Option<Said>> = vec![None; resolvers.len()];
        let target = loop {
            let Some((position, said)) = pending.next().await else {
                // Not reached: once every resolver is known there is a verdict.
                break Err(LookupError::new("the resolvers gave no answer to count"));
            };
            if let Some(slot) = known.get_mut(position) {
                *slot = Some(said);
            }
            if let Some(result) = verdict(resolvers, &known, needed) {
                break result;
            }
        }?;
        drop(pending);
        match target {
            None => Ok(None),
            Some(target) => target
                .to_domain_name()
                .map(Some)
                .ok_or_else(|| LookupError::new("the CNAME target is not a valid owner name")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;
    use crate::dns01::follow_cname;
    use crate::inspector::InspectorConfig;
    use crate::inspector::exchange::{Failure, Reply};
    use crate::inspector::testing::{Behavior, Fake, addr, config_with, nodata, nxdomain, ok, rec};

    fn engine(resolvers: &[SocketAddr]) -> Engine<Fake> {
        Engine::new(config_with(resolvers.to_vec()), Fake::default()).unwrap()
    }

    const NAME: &str = "_acme-challenge.example.org";

    fn cname_to(target: &str) -> Result<Reply, Failure> {
        ok(vec![rec(NAME, RecordType::CNAME, 60, target)])
    }

    fn name() -> DomainName {
        DomainName::parse(NAME).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn two_agreeing_resolvers_decide() {
        let (r1, r2, r3) = (addr(1), addr(2), addr(3));
        let e = engine(&[r1, r2, r3]);
        e.transport
            .reply(r1, NAME, RecordType::CNAME, cname_to("x.example.net."));
        e.transport
            .reply(r2, NAME, RecordType::CNAME, cname_to("x.example.net."));
        // The third never answers, and is not waited for.
        e.transport.on(r3, NAME, RecordType::CNAME, Behavior::Hang);
        *e.transport.delay.lock().unwrap() = Duration::from_millis(10);
        let started = Instant::now();
        let target = e.cname(&name()).await.unwrap();
        assert_eq!(target, Some(DomainName::parse("x.example.net").unwrap()));
        assert_eq!(started.elapsed(), Duration::from_millis(10));
        assert_eq!(
            e.transport.total_calls(),
            3,
            "every resolver is asked at once"
        );
        assert_eq!(e.transport.peak.load(Ordering::SeqCst), 3);

        let e = engine(&[r1, r2]);
        e.transport.reply(r1, NAME, RecordType::CNAME, nxdomain());
        e.transport.reply(r2, NAME, RecordType::CNAME, nodata());
        assert_eq!(e.cname(&name()).await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn disagreement_is_an_error_at_once() {
        let (r1, r2, r3) = (addr(1), addr(2), addr(3));
        let e = engine(&[r1, r2, r3]);
        e.transport
            .reply(r1, NAME, RecordType::CNAME, cname_to("x.example.net."));
        e.transport.reply(r2, NAME, RecordType::CNAME, nodata());
        e.transport.on(r3, NAME, RecordType::CNAME, Behavior::Hang);
        let started = Instant::now();
        let err = e.cname(&name()).await.unwrap_err();
        assert!(err.detail().contains("disagree"));
        assert_eq!(
            started.elapsed(),
            Duration::ZERO,
            "the third is not waited for"
        );

        let e = engine(&[r1, r2]);
        e.transport
            .reply(r1, NAME, RecordType::CNAME, cname_to("x.example.net."));
        e.transport
            .reply(r2, NAME, RecordType::CNAME, cname_to("y.example.net."));
        assert!(e.cname(&name()).await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn timeouts_and_failures_are_not_votes() {
        let (r1, r2, r3, r4) = (addr(1), addr(2), addr(3), addr(4));
        let e = engine(&[r1, r2, r3, r4]);
        e.transport.on(r1, NAME, RecordType::CNAME, Behavior::Hang);
        e.transport
            .reply(r2, NAME, RecordType::CNAME, cname_to("x.example.net."));
        e.transport.reply(
            r3,
            NAME,
            RecordType::CNAME,
            Ok(crate::inspector::testing::reply(2, false, Vec::new())),
        );
        e.transport
            .reply(r4, NAME, RecordType::CNAME, cname_to("x.example.net."));
        let target = e.cname(&name()).await.unwrap();
        assert_eq!(target, Some(DomainName::parse("x.example.net").unwrap()));

        let e = engine(&[r1, r2, r3]);
        e.transport.on(r1, NAME, RecordType::CNAME, Behavior::Hang);
        e.transport
            .reply(r2, NAME, RecordType::CNAME, cname_to("x.example.net."));
        e.transport
            .reply(r3, NAME, RecordType::CNAME, Err(Failure::Timeout));
        let err = e.cname(&name()).await.unwrap_err();
        assert_eq!(
            err.detail(),
            "1 of 2 required resolvers answered (3 configured)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn one_configured_resolver_is_enough_and_none_is_an_error() {
        let r1 = addr(1);
        let e = engine(&[r1]);
        e.transport
            .reply(r1, NAME, RecordType::CNAME, cname_to("x.example.net."));
        assert!(e.cname(&name()).await.unwrap().is_some());
        let mut config = InspectorConfig {
            discovery: crate::inspector::NsDiscovery::Static(vec![
                crate::inspector::NameServer::new(None, r1),
            ]),
            ..InspectorConfig::default()
        };
        config.resolvers.clear();
        let e = Engine::new(config, Fake::default()).unwrap();
        assert!(e.cname(&name()).await.is_err());
    }

    #[test]
    fn a_resolver_listed_twice_cannot_make_a_quorum_alone() {
        let (r1, r2) = (addr(1), addr(2));
        // The first resolver again, written as an IPv4-mapped IPv6 address.
        let mapped: SocketAddr = "[::ffff:192.0.2.1]:53".parse().unwrap();
        assert_eq!(mapped.ip().to_canonical(), r1.ip());
        for resolvers in [
            vec![r1, r1],
            vec![r1, r2, r1],
            vec![r1, mapped],
            vec![mapped, r2, r1],
        ] {
            assert!(
                matches!(
                    Engine::new(config_with(resolvers.clone()), Fake::default()),
                    Err(crate::inspector::InspectorError::Config { detail })
                        if detail.contains("more than once")
                ),
                "{resolvers:?}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_cname_at_another_owner_is_no_vote_for_a_target() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(&[r1, r2]);
        for r in [r1, r2] {
            e.transport.reply(
                r,
                NAME,
                RecordType::CNAME,
                ok(vec![rec(
                    "other.example.org",
                    RecordType::CNAME,
                    60,
                    "evil.example.",
                )]),
            );
        }
        assert_eq!(e.cname(&name()).await.unwrap(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_target_that_cannot_be_an_owner_name_is_an_error() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(&[r1, r2]);
        for r in [r1, r2] {
            e.transport.reply(
                r,
                NAME,
                RecordType::CNAME,
                cname_to("bad\\032label.example."),
            );
        }
        let err = e.cname(&name()).await.unwrap_err();
        assert!(err.detail().contains("not a valid owner name"));
    }

    #[tokio::test(start_paused = true)]
    async fn follow_cname_over_the_quorum_lookup_detects_a_loop() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(&[r1, r2]);
        for r in [r1, r2] {
            e.transport
                .reply(r, NAME, RecordType::CNAME, cname_to("a.example.net."));
            e.transport.reply(
                r,
                "a.example.net",
                RecordType::CNAME,
                ok(vec![rec("a.example.net", RecordType::CNAME, 60, NAME)]),
            );
        }
        struct ByEngine<'a>(&'a Engine<Fake>);
        impl CnameLookup for ByEngine<'_> {
            async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
                self.0.cname(name).await
            }
        }
        let err = follow_cname(&ByEngine(&e), &name(), 8).await.unwrap_err();
        assert!(matches!(err, crate::dns01::CnameError::Loop { .. }));
    }

    /// What one resolver of a scripted lookup does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Does {
        /// Answers a CNAME to this target.
        Target(&'static str),
        /// Answers that there is no CNAME.
        NoCname,
        /// Fails: an answer that is no vote.
        Fails,
        /// Never answers: no vote, known at the query timeout.
        Silent,
        /// Answers with a message that cannot be read.
        Undecodable,
        /// Answers a CNAME record whose data is marked malformed. The transport does not produce
        /// this for a CNAME today (the DNS library refuses the whole message, which is
        /// [`Does::Undecodable`]); the case checks the defense in the classification.
        BrokenData,
        /// Answers over TCP with a message that is not the answer to the question: no vote.
        OffTopic,
        /// Answers two CNAME records with different targets.
        TwoTargets,
    }

    const A: Does = Does::Target("a.example.net.");
    const B: Does = Does::Target("b.example.net.");

    /// The result of a lookup, in a form two runs can be compared in.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Outcome {
        Target(Option<&'static str>),
        Error(String),
    }

    /// The model the lookup has to match whatever the order of arrival: the resolvers counted
    /// one after another in the order of the configuration. Returns the outcome and the
    /// position of the resolver that decides it (the last one when nothing does).
    fn in_configured_order(does: &[Does]) -> (Outcome, usize) {
        let needed = does.len().min(2);
        let mut first: Option<Option<&'static str>> = None;
        let mut votes = 0;
        for (position, resolver) in does.iter().enumerate() {
            let vote = match resolver {
                Does::Fails | Does::Silent | Does::OffTopic => continue,
                Does::Undecodable | Does::BrokenData => {
                    let text = format!(
                        "{} returned an answer that could not be read",
                        addr(at(position))
                    );
                    return (Outcome::Error(text), position);
                }
                Does::TwoTargets => {
                    let text =
                        format!("{} returned more than one CNAME target", addr(at(position)));
                    return (Outcome::Error(text), position);
                }
                Does::NoCname => None,
                Does::Target(target) => Some(*target),
            };
            if first.is_some_and(|earlier| earlier != vote) {
                let text = "the resolvers disagree about the CNAME".to_owned();
                return (Outcome::Error(text), position);
            }
            first = Some(vote);
            votes += 1;
            if votes == needed {
                return (Outcome::Target(vote), position);
            }
        }
        let text = format!(
            "{votes} of {needed} required resolvers answered ({} configured)",
            does.len()
        );
        (Outcome::Error(text), does.len() - 1)
    }

    /// The last octet of the address of the resolver at `position`.
    fn at(position: usize) -> u8 {
        u8::try_from(position + 1).unwrap()
    }

    /// Every order of `count` positions.
    fn orders(count: usize) -> Vec<Vec<usize>> {
        if count == 0 {
            return vec![Vec::new()];
        }
        let mut out = Vec::new();
        for shorter in orders(count - 1) {
            for slot in 0..=shorter.len() {
                let mut order = shorter.clone();
                order.insert(slot, count - 1);
                out.push(order);
            }
        }
        out
    }

    /// One lookup over resolvers that do `does`, the resolver at position `p` answering as the
    /// `rank[p]`-th: the outcome and the time the lookup took.
    async fn lookup(does: &[Does], rank: &[usize]) -> (Outcome, Duration) {
        let resolvers: Vec<SocketAddr> = (0..does.len()).map(|p| addr(at(p))).collect();
        let e = engine(&resolvers);
        for ((resolver, does), rank) in resolvers.iter().zip(does).zip(rank) {
            e.transport.slow(*resolver, arrival(*rank));
            let behavior = match does {
                Does::Target(target) => Behavior::Seq(vec![cname_to(target)]),
                Does::NoCname => Behavior::Seq(vec![nodata()]),
                Does::Fails => Behavior::Seq(vec![Err(Failure::Network("refused".to_owned()))]),
                Does::Silent => Behavior::Hang,
                Does::Undecodable => Behavior::Seq(vec![Err(Failure::Unreadable(
                    "the answer could not be decoded".to_owned(),
                ))]),
                Does::BrokenData => {
                    let mut bad = rec(NAME, RecordType::CNAME, 60, "a.example.net.");
                    bad.data = Err("invalid record data: broken".to_owned());
                    Behavior::Seq(vec![ok(vec![bad])])
                }
                Does::OffTopic => Behavior::Seq(vec![Err(Failure::Other(
                    "the TCP answer does not match the question".to_owned(),
                ))]),
                Does::TwoTargets => Behavior::Seq(vec![ok(vec![
                    rec(NAME, RecordType::CNAME, 60, "a.example.net."),
                    rec(NAME, RecordType::CNAME, 60, "b.example.net."),
                ])]),
            };
            e.transport.on(*resolver, NAME, RecordType::CNAME, behavior);
        }
        let started = Instant::now();
        let outcome = match e.cname(&name()).await {
            Ok(None) => Outcome::Target(None),
            Ok(Some(target)) => {
                let known = [A, B].into_iter().find_map(|does| match does {
                    Does::Target(text) if DomainName::parse(text).unwrap() == target => Some(text),
                    _ => None,
                });
                Outcome::Target(Some(known.expect("a scripted target")))
            }
            Err(err) => Outcome::Error(err.detail().to_owned()),
        };
        (outcome, started.elapsed())
    }

    /// When the resolver that answers as the `rank`-th answers.
    fn arrival(rank: usize) -> Duration {
        Duration::from_millis(100) * u32::try_from(rank + 1).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn the_result_is_the_same_for_every_order_of_arrival() {
        let sets: &[&[Does]] = &[
            // A quorum, and what a third resolver says behind it changes nothing.
            &[A, A, B],
            &[A, A, Does::Undecodable],
            &[A, A, Does::BrokenData],
            &[A, A, Does::Silent],
            &[Does::NoCname, Does::NoCname, A],
            // Two different votes among the first two votes.
            &[B, A, A],
            &[A, B, A],
            &[Does::NoCname, A, Does::NoCname],
            &[A, Does::NoCname, A, A],
            // A resolver without a vote is passed over.
            &[Does::Fails, A, A],
            &[A, Does::Fails, A],
            &[Does::Silent, A, A, B],
            &[Does::Silent, A, B, A],
            &[A, Does::Silent, B, A],
            &[Does::Fails, Does::Silent, A, Does::Fails, A],
            &[Does::OffTopic, A, A],
            &[A, Does::OffTopic, Does::Silent, A],
            // An answer that cannot be used ends the lookup when it is counted: two agreeing
            // resolvers do not outvote it.
            &[Does::Undecodable, A, A],
            &[A, Does::Undecodable, A],
            &[Does::BrokenData, A, A],
            &[A, Does::BrokenData, A],
            &[Does::Silent, Does::BrokenData, A, A],
            &[A, Does::TwoTargets, A],
            &[Does::Fails, A, Does::TwoTargets, A],
            // Too few votes.
            &[Does::Fails, Does::Fails, A],
            &[Does::Fails, Does::Silent, Does::Fails, A],
            &[Does::Silent, Does::Silent],
            // Fewer than two resolvers: one vote decides.
            &[A],
            &[Does::Undecodable],
            &[Does::BrokenData],
        ];
        let timeout = InspectorConfig::default().query_timeout;
        for does in sets {
            let (expected, deciding) = in_configured_order(does);
            for rank in orders(does.len()) {
                let (outcome, elapsed) = lookup(does, &rank).await;
                assert_eq!(outcome, expected, "{does:?} arriving as {rank:?}");
                // The lookup ends when the deciding resolver and all before it are known,
                // however late the others are.
                let known_at = |position: usize| match does[position] {
                    Does::Silent => timeout,
                    _ => arrival(rank[position]),
                };
                let needed = (0..=deciding).map(known_at).max().unwrap();
                assert_eq!(elapsed, needed, "{does:?} arriving as {rank:?}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn silent_resolvers_cost_one_query_timeout_together() {
        // Fourteen resolvers that never answer in front of two that agree.
        let resolvers: Vec<SocketAddr> = (1..=16).map(addr).collect();
        let e = engine(&resolvers);
        for resolver in &resolvers[..14] {
            e.transport
                .on(*resolver, NAME, RecordType::CNAME, Behavior::Hang);
        }
        for resolver in &resolvers[14..] {
            e.transport.reply(
                *resolver,
                NAME,
                RecordType::CNAME,
                cname_to("x.example.net."),
            );
        }
        *e.transport.delay.lock().unwrap() = Duration::from_millis(10);
        let started = Instant::now();
        let target = e.cname(&name()).await.unwrap();
        assert_eq!(target, Some(DomainName::parse("x.example.net").unwrap()));
        // One after another, the fourteen would have taken fourteen timeouts.
        assert_eq!(started.elapsed(), e.config.query_timeout);
        assert_eq!(e.transport.total_calls(), 16, "one question per resolver");
        assert_eq!(e.transport.peak.load(Ordering::SeqCst), 16);
    }

    #[tokio::test(start_paused = true)]
    async fn questions_still_under_way_are_dropped_with_the_result() {
        let (r1, r2, r3) = (addr(1), addr(2), addr(3));
        let e = engine(&[r1, r2, r3]);
        for resolver in [r1, r2] {
            e.transport.reply(
                resolver,
                NAME,
                RecordType::CNAME,
                cname_to("x.example.net."),
            );
        }
        e.transport.on(r3, NAME, RecordType::CNAME, Behavior::Hang);
        *e.transport.delay.lock().unwrap() = Duration::from_millis(10);
        e.cname(&name()).await.unwrap();
        assert_eq!(e.transport.total_calls(), 3);
        assert_eq!(
            e.transport.in_flight(),
            0,
            "the question to the third resolver ended with the lookup"
        );
    }
}
