//! A question followed through CNAME links at the authoritative servers (design section 8.14).

use std::sync::{Mutex, PoisonError};

use super::exchange::Transport;
use super::exchange::bounded;
use super::{
    Answer, Discovery, Engine, InspectorError, NameServer, NsSource, Question, Until, ask_for, at,
    authority_name,
};
use crate::dns01::{CnameError, CnameLookup, LookupError, follow_cname};
use crate::error::StopCause;
use crate::name::{DomainName, TargetName};
use crate::record::RecordData;
use crate::stop;

/// A question asked at the authoritative servers and followed through CNAME links, also into
/// other zones: the result of [`Inspector::resolve`](super::Inspector::resolve).
///
/// `links` holds one entry per name that was asked, the name of the question first. Every
/// entry says which zone the name belongs to, which servers were asked and where their list
/// came from, and what each of them answered, so that an application can show where an answer
/// came from. `end` says how the walk ended; [`Resolution::answers`] are the rows of the name
/// it ended at.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Resolution {
    /// The question that was asked.
    pub question: Question,
    /// The names asked, in order: the name of the question, then the target of each CNAME
    /// that was followed. Empty only when the zone of the first name could not be found, or
    /// when a stop ended the walk before the first name was asked.
    pub links: Vec<ChainLink>,
    /// How the walk ended.
    pub end: ChainEnd,
}

impl Resolution {
    /// The name the walk ended at: the last name asked, or the name of the question when
    /// nothing was asked.
    #[must_use]
    pub fn name(&self) -> &DomainName {
        self.links
            .last()
            .map_or(&self.question.name, |link| &link.name)
    }

    /// The answers to the question at the name the chain ends at, one row per server of that
    /// name's zone: `Some` only when the walk ended with [`ChainEnd::Answered`]. The rows are
    /// those of the last entry of `links`.
    ///
    /// An answered walk is not a positive answer: the rows can be [`Answer::NoData`],
    /// [`Answer::NxDomain`], [`Answer::Timeout`] or anything else a server says.
    #[must_use]
    pub fn answers(&self) -> Option<&[(NameServer, Answer)]> {
        match (&self.end, self.links.last()) {
            (ChainEnd::Answered, Some(link)) => Some(&link.answers),
            _ => None,
        }
    }

    /// True when the servers of every name agreed with each other
    /// ([`ChainLink::servers_agree`]).
    #[must_use]
    pub fn servers_agree(&self) -> bool {
        self.links.iter().all(ChainLink::servers_agree)
    }
}

/// One name of a [`Resolution`]: its zone, the servers asked and their answers.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ChainLink {
    /// The name asked.
    pub name: DomainName,
    /// The zone the name belongs to with its name servers and their source, as
    /// [`Inspector::discover_zone_of`](super::Inspector::discover_zone_of) found them.
    pub servers: Discovery,
    /// What each server answered to the question at this name, in the order of
    /// [`Discovery::servers`]. A server that is not asked has an [`Answer::NotAsked`] with
    /// the reason.
    pub answers: Vec<(NameServer, Answer)>,
    /// The CNAME target of this name, when its servers name one that is a valid owner name. On
    /// the last link it is `None` when the walk ended with `ChainEnd::Answered`, `Conflict` or
    /// `InvalidTarget`, and when a stop cut the round of the last link; with `Loop`, `TooLong`
    /// or `Failed`, and with `Stopped` before the target was asked, the last link still names
    /// the target that was not asked, or whose zone was not found.
    pub target: Option<DomainName>,
}

impl ChainLink {
    /// The apex of the zone the name belongs to.
    #[must_use]
    pub fn zone(&self) -> &DomainName {
        self.servers.zone()
    }

    /// Where the list of the zone's servers came from.
    #[must_use]
    pub fn source(&self) -> NsSource {
        self.servers.source()
    }

    /// True unless two servers said different things about the name: a CNAME at one and
    /// data, or no data, at another; different CNAME targets; different record sets. TTLs
    /// are not compared. A server that said nothing about the name (a timeout, a refusal, a
    /// failure, one that is not asked) is not a disagreement; its row shows what happened.
    ///
    /// The walk follows a CNAME that at least one server answers, as long as no server names
    /// another target, so a name where this is false may have been followed although some
    /// servers answer the question at the name itself.
    #[must_use]
    pub fn servers_agree(&self) -> bool {
        let mut said = self
            .answers
            .iter()
            .filter_map(|(_, answer)| statement(answer));
        match said.next() {
            Some(first) => said.all(|other| other == first),
            None => true,
        }
    }
}

/// How the walk of a [`Resolution`] ended.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ChainEnd {
    /// At a name that no server of its zone answers with a CNAME: the rows of the last entry
    /// are the answers to the question.
    Answered,
    /// A CNAME points back to a name the walk has already asked.
    #[non_exhaustive]
    Loop {
        /// The repeated name.
        name: DomainName,
    },
    /// The chain has more links than
    /// [`InspectorConfig::max_cname_links`](super::InspectorConfig::max_cname_links).
    #[non_exhaustive]
    TooLong {
        /// The limit.
        max: usize,
    },
    /// The servers of the last name asked answer with different CNAME targets. Their rows
    /// show which server named which.
    Conflict,
    /// A CNAME of the last name asked points to a name that cannot be an owner name.
    #[non_exhaustive]
    InvalidTarget {
        /// The target.
        target: TargetName,
    },
    /// The zone or the name servers of a name could not be found: the error of
    /// [`Inspector::discover_zone_of`](super::Inspector::discover_zone_of) for it. For the
    /// first name `links` is empty; for a later one the name is the target of the last entry.
    #[non_exhaustive]
    Failed {
        /// The name whose zone was looked for.
        name: DomainName,
        /// Why it was not found.
        error: Box<InspectorError>,
    },
    /// The [`StopSignal`](crate::StopSignal) the walk ran under fired, or its deadline passed
    /// ([`Within::with_stop`](super::Within::with_stop), design section 8.15). The links
    /// walked before are kept. When the stop cut the round of a name, that name is the last
    /// entry of `links`, with the answers that arrived and
    /// [`Answer::Stopped`](super::Answer::Stopped) for the others; when it came before the name
    /// was asked (its discovery included), the name is the target of the last entry, or the
    /// name of the question with `links` empty.
    #[non_exhaustive]
    Stopped {
        /// The name the walk was asking, or about to ask.
        name: DomainName,
        /// What ended the walk: the signal, or the deadline of the signal.
        cause: StopCause,
        /// Where the walk stopped, for a person.
        detail: String,
    },
}

impl ChainEnd {
    /// The end of a walk stopped at `name` by the stop of a safe point that returned `error`.
    pub(crate) fn stopped_by(name: &DomainName, error: &crate::Error) -> ChainEnd {
        ChainEnd::Stopped {
            name: name.clone(),
            cause: error.stop_cause().unwrap_or(StopCause::Signal),
            detail: bounded(error.detail().map_or(at::LINK, |detail| detail.as_str())),
        }
    }
}

/// What an answer says about a name, for comparing servers: nothing for an answer that says
/// nothing.
#[derive(PartialEq, Eq)]
enum Statement<'a> {
    Records(&'a [RecordData]),
    NoData,
    NxDomain,
    Cname(&'a TargetName),
}

fn statement(answer: &Answer) -> Option<Statement<'_>> {
    match answer {
        Answer::Records { records, .. } => Some(Statement::Records(records)),
        Answer::NoData => Some(Statement::NoData),
        Answer::NxDomain => Some(Statement::NxDomain),
        Answer::Cname(target) => Some(Statement::Cname(target)),
        _ => None,
    }
}

/// The CNAME target the answers name: `Ok(None)` when no server answers a CNAME, `Err` when
/// two servers name different targets.
fn target_of(answers: &[(NameServer, Answer)]) -> Result<Option<&TargetName>, ()> {
    let mut found: Option<&TargetName> = None;
    for (_, answer) in answers {
        if let Answer::Cname(target) = answer {
            match found {
                Some(known) if known != target => return Err(()),
                _ => found = Some(target),
            }
        }
    }
    Ok(found)
}

/// The CNAME lookup of one walk: it asks the servers of the zone of each name the question
/// itself, keeps what they said, and tells [`follow_cname`] whether to go on. The rules of the
/// chain (the limit, the loop) are those of [`follow_cname`] and nothing else.
struct Walk<'a, T> {
    engine: &'a Engine<T>,
    question: &'a Question,
    until: Until,
    kept: Mutex<Kept>,
}

#[derive(Default)]
struct Kept {
    links: Vec<ChainLink>,
    /// Why the lookup that returned an error did so.
    end: Option<ChainEnd>,
}

impl<T: Transport> Walk<'_, T> {
    fn end(&self, end: ChainEnd, said: &str) -> LookupError {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner).end = Some(end);
        LookupError::new(said)
    }

    fn failed(&self, name: &DomainName, error: InspectorError) -> LookupError {
        let said = error.to_string();
        let end = match error {
            InspectorError::Stopped { cause, detail, .. } => ChainEnd::Stopped {
                name: name.clone(),
                cause,
                detail,
            },
            error => ChainEnd::Failed {
                name: name.clone(),
                error: Box::new(error),
            },
        };
        self.end(end, &said)
    }
}

impl<T: Transport> CnameLookup for Walk<'_, T> {
    async fn cname(&self, name: &DomainName) -> Result<Option<DomainName>, LookupError> {
        // A safe point before each name of the chain (design section 8.15).
        if let Err(stopped) = stop::point(at::LINK) {
            let said = stopped.to_string();
            return Err(self.end(ChainEnd::stopped_by(name, &stopped), &said));
        }
        // For DS the servers of the parent side of a cut at the name (design section 8.13).
        let question = Question::new(name.clone(), self.question.rtype);
        let servers = match self.engine.discovery_for(&question, self.until).await {
            Ok(servers) => servers,
            Err(error) => return Err(self.failed(name, error)),
        };
        let answers = match self
            .engine
            .observe_at(&servers, std::slice::from_ref(&question), self.until)
            .await
        {
            Ok(rows) => rows
                .into_iter()
                .map(|(server, mut answers)| {
                    // One question, one answer per server.
                    let answer = answers.pop().unwrap_or(Answer::Timeout);
                    (server, answer)
                })
                .collect::<Vec<_>>(),
            // A round the stop cut: the name is a link, with the answers that arrived.
            Err(InspectorError::Stopped {
                cause,
                detail,
                rows,
                ..
            }) if !rows.is_empty() => {
                let answers = rows
                    .into_iter()
                    .map(|(server, mut answers)| (server, answers.pop().unwrap_or(Answer::Stopped)))
                    .collect();
                self.kept
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .links
                    .push(ChainLink {
                        name: name.clone(),
                        servers,
                        answers,
                        target: None,
                    });
                let said = detail.clone();
                return Err(self.end(
                    ChainEnd::Stopped {
                        name: name.clone(),
                        cause,
                        detail,
                    },
                    &said,
                ));
            }
            Err(error) => return Err(self.failed(name, error)),
        };
        let (target, end) = match target_of(&answers) {
            Ok(None) => (None, None),
            Ok(Some(target)) => match target.to_domain_name() {
                Some(owner) => (Some(owner), None),
                None => (
                    None,
                    Some((
                        ChainEnd::InvalidTarget {
                            target: target.clone(),
                        },
                        "the CNAME target is not a valid owner name",
                    )),
                ),
            },
            Err(()) => (
                None,
                Some((
                    ChainEnd::Conflict,
                    "the name servers answer with different CNAME targets",
                )),
            ),
        };
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .links
            .push(ChainLink {
                name: name.clone(),
                servers,
                answers,
                target: target.clone(),
            });
        match end {
            Some((end, said)) => Err(self.end(end, said)),
            None => Ok(target),
        }
    }
}

impl<T: Transport> Engine<T> {
    /// The question followed through CNAME links at the authoritative servers, all of it no
    /// later than `until`.
    pub(crate) async fn resolve(
        &self,
        question: &Question,
        until: Until,
    ) -> Result<Resolution, InspectorError> {
        // A type that cannot be asked, and DS at the root, are refused before anything is sent.
        ask_for(question, false).map_err(|detail| InspectorError::invalid(&detail))?;
        authority_name(question)?;
        let walk = Walk {
            engine: self,
            question,
            until,
            kept: Mutex::new(Kept::default()),
        };
        let followed = follow_cname(&walk, &question.name, self.config.max_cname_links).await;
        let Kept { links, end } = walk
            .kept
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        let end = match followed {
            Ok(_) => ChainEnd::Answered,
            Err(CnameError::Loop { name }) => ChainEnd::Loop { name },
            Err(CnameError::TooLong { max, .. }) => ChainEnd::TooLong { max },
            Err(CnameError::Lookup { name, detail }) => end.unwrap_or_else(|| {
                // Not reached: every lookup that fails says why.
                ChainEnd::Failed {
                    error: Box::new(InspectorError::no_servers(&name, &detail)),
                    name,
                }
            }),
        };
        Ok(Resolution {
            question: question.clone(),
            links,
            end,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;
    use crate::inspector::exchange::{Failure, Reply};
    use crate::inspector::testing::{Behavior, Fake, addr, config_with, negative, nodata, ok, rec};
    use crate::inspector::{DiscoveryFailure, InspectorConfig, NsDiscovery};
    use crate::record::RecordType;

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    fn question(owner: &str) -> Question {
        Question::new(name(owner), RecordType::TXT)
    }

    fn cname(from: &str, to: &str) -> Result<Reply, Failure> {
        ok(vec![rec(from, RecordType::CNAME, 60, to)])
    }

    fn txt(owner: &str, value: &str) -> Result<Reply, Failure> {
        ok(vec![rec(
            owner,
            RecordType::TXT,
            60,
            &format!("\"{value}\""),
        )])
    }

    fn static_engine(servers: &[SocketAddr]) -> Engine<Fake> {
        let config = InspectorConfig {
            resolvers: Vec::new(),
            discovery: NsDiscovery::Static(
                servers.iter().map(|a| NameServer::new(None, *a)).collect(),
            ),
            ..InspectorConfig::default()
        };
        Engine::new(config, Fake::default()).unwrap()
    }

    /// `owner` is a name inside `zone` at every server: the SOA question says so.
    fn inside(e: &Engine<Fake>, servers: &[SocketAddr], owner: &str, zone: &str) {
        for server in servers {
            e.transport
                .reply(*server, owner, RecordType::SOA, negative(zone, true, true));
        }
    }

    /// A chain `c0.z0.test` → `c1.z1.test` → … of `links` links over as many zones plus one,
    /// with a TXT record at its end, all at one static server.
    fn chain(e: &Engine<Fake>, server: SocketAddr, links: usize) {
        for k in 0..=links {
            let owner = format!("c{k}.z{k}.test");
            inside(e, &[server], &owner, &format!("z{k}.test"));
            let answer = if k == links {
                txt(&owner, "end")
            } else {
                cname(&owner, &format!("c{}.z{}.test.", k + 1, k + 1))
            };
            e.transport.reply(server, &owner, RecordType::TXT, answer);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_chain_is_followed_across_zones_and_every_link_is_reported() {
        let server = addr(1);
        for links in [0usize, 1, 2] {
            let e = static_engine(&[server]);
            chain(&e, server, links);
            let found = e.resolve(&question("c0.z0.test"), None).await.unwrap();
            assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
            assert_eq!(found.links.len(), links + 1);
            for (k, link) in found.links.iter().enumerate() {
                assert_eq!(link.name, name(&format!("c{k}.z{k}.test")));
                assert_eq!(link.zone(), &name(&format!("z{k}.test")));
                assert_eq!(link.source(), NsSource::Static);
                assert_eq!(link.answers.len(), 1);
                let next = (k < links).then(|| name(&format!("c{}.z{}.test", k + 1, k + 1)));
                assert_eq!(link.target, next);
                assert!(link.servers_agree());
            }
            assert_eq!(found.name(), &name(&format!("c{links}.z{links}.test")));
            let rows = found.answers().unwrap();
            assert!(
                matches!(&rows[0].1, Answer::Records { records, .. } if records[0].as_str() == "\"end\""),
                "{rows:?}"
            );
            // Per name: the SOA question that finds the zone, then the question itself.
            assert_eq!(e.transport.total_calls(), 2 * (links + 1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_limit_and_the_loop_are_those_of_follow_cname() {
        let server = addr(1);
        // Exactly the limit is followed to its end.
        let e = static_engine(&[server]);
        chain(&e, server, 8);
        let found = e.resolve(&question("c0.z0.test"), None).await.unwrap();
        assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
        assert_eq!(found.links.len(), 9);

        // One more is too long: the nine names up to the limit were asked, the tenth not.
        let e = static_engine(&[server]);
        chain(&e, server, 9);
        let found = e.resolve(&question("c0.z0.test"), None).await.unwrap();
        assert!(
            matches!(found.end, ChainEnd::TooLong { max: 8, .. }),
            "{found:?}"
        );
        assert_eq!(found.links.len(), 9);
        assert!(found.answers().is_none());
        assert_eq!(found.links[8].target, Some(name("c9.z9.test")));
        assert_eq!(e.transport.total_calls(), 18);

        // The limit is a setting.
        let mut config = static_engine(&[server]).config.clone();
        config.max_cname_links = 1;
        let e = Engine::new(config, Fake::default()).unwrap();
        chain(&e, server, 2);
        let found = e.resolve(&question("c0.z0.test"), None).await.unwrap();
        assert!(
            matches!(found.end, ChainEnd::TooLong { max: 1, .. }),
            "{found:?}"
        );
        let mut config = static_engine(&[server]).config.clone();
        config.max_cname_links = InspectorConfig::CNAME_LINKS_CEILING + 1;
        assert!(matches!(
            Engine::new(config, Fake::default()),
            Err(InspectorError::Config { .. })
        ));

        // A loop, back to the first name.
        let e = static_engine(&[server]);
        inside(&e, &[server], "a.z0.test", "z0.test");
        inside(&e, &[server], "b.z1.test", "z1.test");
        e.transport.reply(
            server,
            "a.z0.test",
            RecordType::TXT,
            cname("a.z0.test", "b.z1.test."),
        );
        e.transport.reply(
            server,
            "b.z1.test",
            RecordType::TXT,
            cname("b.z1.test", "a.z0.test."),
        );
        let found = e.resolve(&question("a.z0.test"), None).await.unwrap();
        assert!(
            matches!(&found.end, ChainEnd::Loop { name: at, .. } if *at == name("a.z0.test")),
            "{found:?}"
        );
        assert_eq!(found.links.len(), 2);
        assert_eq!(e.transport.total_calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn servers_that_disagree_about_a_link_are_visible() {
        let (s1, s2, s3) = (addr(1), addr(2), addr(3));
        // One server has the CNAME, one still has the data, one does not answer.
        let e = static_engine(&[s1, s2, s3]);
        inside(&e, &[s1], "a.z0.test", "z0.test");
        inside(&e, &[s1], "b.z0.test", "z0.test");
        e.transport.reply(
            s1,
            "a.z0.test",
            RecordType::TXT,
            cname("a.z0.test", "b.z0.test."),
        );
        e.transport
            .reply(s2, "a.z0.test", RecordType::TXT, txt("a.z0.test", "old"));
        e.transport
            .on(s3, "a.z0.test", RecordType::TXT, Behavior::Hang);
        for server in [s1, s2, s3] {
            e.transport.reply(
                server,
                "b.z0.test",
                RecordType::TXT,
                txt("b.z0.test", "new"),
            );
        }
        let found = e.resolve(&question("a.z0.test"), None).await.unwrap();
        // The CNAME is followed, and the link says that not every server gave it.
        assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
        assert_eq!(found.links.len(), 2);
        let first = &found.links[0];
        assert!(!first.servers_agree());
        assert!(!found.servers_agree());
        assert!(matches!(first.answers[0].1, Answer::Cname(_)));
        assert!(matches!(first.answers[1].1, Answer::Records { .. }));
        assert_eq!(first.answers[2].1, Answer::Timeout);
        assert!(found.links[1].servers_agree());

        // A server that only fails to answer is not a disagreement.
        let e = static_engine(&[s1, s3]);
        inside(&e, &[s1], "a.z0.test", "z0.test");
        e.transport
            .reply(s1, "a.z0.test", RecordType::TXT, txt("a.z0.test", "v"));
        e.transport
            .on(s3, "a.z0.test", RecordType::TXT, Behavior::Hang);
        let found = e.resolve(&question("a.z0.test"), None).await.unwrap();
        assert!(found.servers_agree());

        // Two targets: the walk cannot choose and ends there, with both rows.
        let e = static_engine(&[s1, s2]);
        inside(&e, &[s1], "a.z0.test", "z0.test");
        e.transport.reply(
            s1,
            "a.z0.test",
            RecordType::TXT,
            cname("a.z0.test", "b.z0.test."),
        );
        e.transport.reply(
            s2,
            "a.z0.test",
            RecordType::TXT,
            cname("a.z0.test", "c.z0.test."),
        );
        let found = e.resolve(&question("a.z0.test"), None).await.unwrap();
        assert!(matches!(found.end, ChainEnd::Conflict), "{found:?}");
        assert_eq!(found.links.len(), 1);
        assert_eq!(found.links[0].target, None);
        assert!(!found.links[0].servers_agree());
        assert!(found.answers().is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_whose_zone_cannot_be_found_ends_the_walk_with_the_error() {
        let server = addr(1);
        let e = static_engine(&[server]);
        inside(&e, &[server], "a.z0.test", "z0.test");
        e.transport.reply(
            server,
            "a.z0.test",
            RecordType::TXT,
            cname("a.z0.test", "b.elsewhere.test."),
        );
        // The server refuses everything about the target.
        let found = e.resolve(&question("a.z0.test"), None).await.unwrap();
        match &found.end {
            ChainEnd::Failed {
                name: at, error, ..
            } => {
                assert_eq!(*at, name("b.elsewhere.test"));
                assert!(
                    matches!(
                        **error,
                        InspectorError::NoNameServers {
                            cause: DiscoveryFailure::Other,
                            ..
                        }
                    ),
                    "{error:?}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(found.links.len(), 1);
        assert_eq!(found.name(), &name("a.z0.test"));

        // A type that cannot be asked is refused before anything is sent.
        let calls = e.transport.total_calls();
        let any = Question::new(name("a.z0.test"), RecordType::from_code(255));
        assert!(matches!(
            e.resolve(&any, None).await,
            Err(InspectorError::InvalidInput { .. })
        ));
        assert_eq!(e.transport.total_calls(), calls);
    }

    #[tokio::test(start_paused = true)]
    async fn one_deadline_bounds_the_whole_chain() {
        let server = addr(1);
        let e = static_engine(&[server]);
        chain(&e, server, 3);
        // Every answer takes 400 ms: the first name (two questions) fits into one second, and
        // the second name's zone is being looked for when the deadline passes.
        *e.transport.delay.lock().unwrap() = Duration::from_millis(400);
        let started = Instant::now();
        let found = e
            .resolve(
                &question("c0.z0.test"),
                Some(Instant::now() + Duration::from_secs(1)),
            )
            .await
            .unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert_eq!(found.links.len(), 1);
        match &found.end {
            ChainEnd::Failed {
                name: at, error, ..
            } => {
                assert_eq!(*at, name("c1.z1.test"));
                assert!(
                    matches!(
                        **error,
                        InspectorError::NoNameServers {
                            cause: DiscoveryFailure::TimedOut,
                            ..
                        }
                    ),
                    "{error:?}"
                );
            }
            other => panic!("{other:?}"),
        }

        // A deadline that passes during the question itself leaves a row without an answer.
        let e = static_engine(&[server]);
        chain(&e, server, 0);
        *e.transport.delay.lock().unwrap() = Duration::from_millis(400);
        let found = e
            .resolve(
                &question("c0.z0.test"),
                Some(Instant::now() + Duration::from_millis(600)),
            )
            .await
            .unwrap();
        assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
        assert_eq!(found.answers().unwrap()[0].1, Answer::Timeout);

        // After the deadline nothing is sent.
        let e = static_engine(&[server]);
        chain(&e, server, 1);
        let found = e
            .resolve(&question("c0.z0.test"), Some(Instant::now()))
            .await
            .unwrap();
        assert!(matches!(found.end, ChainEnd::Failed { .. }), "{found:?}");
        assert!(found.links.is_empty());
        assert_eq!(e.transport.total_calls(), 0);
    }

    /// The chain with discovery through resolvers: the zone of every name and its servers
    /// come from the resolver, the answers from the servers.
    #[tokio::test(start_paused = true)]
    async fn through_resolvers_every_link_has_the_servers_of_its_own_zone() {
        let resolver = addr(9);
        let e = Engine::new(config_with(vec![resolver]), Fake::default()).unwrap();
        for (owner, zone, host, ip) in [
            (
                "a.example.org",
                "example.org",
                "ns.example.org",
                "192.0.2.1",
            ),
            (
                "b.example.net",
                "example.net",
                "ns.example.net",
                "192.0.2.2",
            ),
        ] {
            e.transport.reply(
                resolver,
                owner,
                RecordType::SOA,
                negative(zone, true, false),
            );
            e.transport.reply(
                resolver,
                zone,
                RecordType::NS,
                ok(vec![rec(zone, RecordType::NS, 300, &format!("{host}."))]),
            );
            e.transport.reply(
                resolver,
                host,
                RecordType::A,
                ok(vec![rec(host, RecordType::A, 300, ip)]),
            );
        }
        e.transport.reply(
            addr(1),
            "a.example.org",
            RecordType::TXT,
            cname("a.example.org", "b.example.net."),
        );
        e.transport
            .reply(addr(2), "b.example.net", RecordType::TXT, nodata());
        let found = e.resolve(&question("a.example.org"), None).await.unwrap();
        assert!(matches!(found.end, ChainEnd::Answered), "{found:?}");
        assert_eq!(found.links.len(), 2);
        assert_eq!(found.links[0].zone(), &name("example.org"));
        assert_eq!(found.links[0].source(), NsSource::Recursive);
        assert_eq!(found.links[0].answers[0].0.query_addr(), Some(addr(1)));
        assert_eq!(found.links[1].zone(), &name("example.net"));
        assert_eq!(found.links[1].answers[0].0.query_addr(), Some(addr(2)));
        assert_eq!(found.answers().unwrap()[0].1, Answer::NoData);
    }
}
