//! Name-server discovery from the root (design section 8.12): the delegations are followed
//! from the root servers down to the zone, and no recursive resolver is asked.
//!
//! One [`Descent`] serves one discovery. It asks every question with recursion not desired and
//! reads three things from an answer: an authoritative answer (the AA flag), which ends a
//! walk; a referral, which names the servers of a zone cut closer to the name; and anything
//! else, which makes it ask the next server of the cut. The servers of the cuts it has seen,
//! and the addresses it has established, are kept for the rest of the discovery, so the walk
//! for the address of a name server starts at the deepest cut already known.
//!
//! A server of a cut is only ever asked about names at or below that cut: a walk starts at the
//! deepest cut known that holds the name, and follows a referral only toward the name. At the
//! root one more rule applies ([`from_a_root`]): an authoritative answer about a name below a
//! top-level domain is not one a root server gives, so it does not end the walk.
//!
//! What bounds it: every question by the query timeout and the deadline of the call, the
//! number of questions by [`MAX_DESCENT_QUESTIONS`], the nesting of address lookups for name
//! servers that come without glue by [`MAX_GLUELESS_DEPTH`], CNAME links in an address lookup
//! by [`MAX_ANSWER_CNAME_LINKS`], and the whole by the discovery timeout of the caller. A walk
//! cannot loop: a referral is followed only to a cut strictly below the one whose server gave
//! it, and a name whose address is being looked up is not looked up again inside that lookup.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;

use tokio::time::Instant;

use super::answer::{MAX_ANSWER_CNAME_LINKS, Mode};
use super::discovery::{
    MAX_ADDRESSES_PER_NAME, MAX_NS_NAMES, MAX_ZONE_CLIMB, ZoneHint, owner_name, refusal, soa_zone,
};
use super::exchange::{Ask, Reply, Transport};
use super::{Answer, DiscoveryFailure, Engine, InspectorError, IpFamilies, Until};
use crate::name::{DomainName, TargetName};
use crate::record::{RecordData, RecordType};

/// Most questions of one discovery from the root. A zone under a top-level domain with name
/// servers under another one takes seven; the bound is what keeps a broken or hostile
/// delegation from costing more.
pub(crate) const MAX_DESCENT_QUESTIONS: usize = 160;

/// How deep address lookups for name servers without glue nest: the lookup of such a server's
/// address may itself meet a server without glue, and that one's lookup may not.
pub(crate) const MAX_GLUELESS_DEPTH: usize = 2;

/// How many root servers may leave a question without an answer before the walk stops asking
/// the others: with every root hint silent, as behind a firewall that drops DNS, a walk would
/// otherwise spend one query timeout on each of thirteen servers and run into the discovery
/// timeout without ever saying what is wrong. A root server that answers something unusable
/// costs no time and does not count.
pub(crate) const ROOT_SILENT_LIMIT: usize = 2;

/// The port of every server a referral names.
const DNS_PORT: u16 = 53;

const TYPE_A: u16 = 1;
const TYPE_NS: u16 = 2;
const TYPE_SOA: u16 = 6;
const TYPE_AAAA: u16 = 28;

/// The wire form of the root name.
const ROOT: &[u8] = &[0];

/// The wire form of `root-servers.net`, the zone that holds the names of the root servers
/// themselves (`a.root-servers.net` to `m.root-servers.net`, as the root hints file names
/// them) and that the root servers also serve.
const ROOT_SERVERS_NET: &[u8] = b"\x0croot-servers\x03net\x00";

/// The kind, in the detail of a failed walk, of an authoritative answer from a server of the
/// root that no root server gives ([`from_a_root`]).
const NOT_FROM_A_ROOT: &str = "authoritative_below_a_top_level_domain";

/// One server of a zone cut: an address to ask, or a name whose address has to be found first.
#[derive(Clone, Debug)]
enum Hop {
    /// A root hint, or glue from the referral.
    Addr(SocketAddr),
    /// A name server the referral gave no usable glue for.
    Name(TargetName),
}

/// What a referral said about a zone cut.
#[derive(Clone, Debug)]
struct Cut {
    /// The servers to ask, addresses first.
    hops: Vec<Hop>,
    /// The NS names of the delegation. Empty for the root.
    names: Vec<TargetName>,
    /// The glue of the delegation in the configured address families, by the wire form of the
    /// NS name, before the address policy: what the parent says the addresses are.
    glue: Vec<(Vec<u8>, IpAddr)>,
    /// What was left out of `names` or `glue` when the referral was read. On the way down
    /// that costs a server to ask; as the result of a discovery it would be a shortened list,
    /// so a delegation with anything left out is not taken for one.
    left_out: Option<LeftOut>,
}

/// What a referral held that its [`Cut`] does not.
#[derive(Clone, Copy, Debug)]
enum LeftOut {
    /// An NS value that cannot be read.
    Unreadable,
    /// More NS names than [`MAX_NS_NAMES`]: this many.
    Names(usize),
    /// More glue addresses of one name and family than [`MAX_ADDRESSES_PER_NAME`]: this many.
    Addresses(usize),
}

/// The authoritative answer a walk ended with.
#[derive(Debug)]
enum Found {
    /// Records of the asked type owned by the asked name.
    Records(Vec<RecordData>),
    /// The name is a CNAME.
    Cname(TargetName),
    /// The name does not exist or has no such data; the text names which.
    Negative(&'static str),
}

/// An authoritative answer and where it came from.
struct Walked {
    found: Found,
    /// The owners of the SOA records in the authority section of the answer.
    soa: Vec<Vec<u8>>,
    /// The cut whose server gave the answer.
    cut: Vec<u8>,
}

/// What one question to one server of a cut gave.
enum Step {
    /// An authoritative answer, with the owners of the SOA records in its authority section.
    Found(Found, Vec<Vec<u8>>),
    /// A referral to this cut.
    Referral(Vec<u8>, Cut),
    /// Nothing to go on: the kind of the answer, for the error, and whether a DNS message
    /// arrived (as opposed to a timeout or a network error).
    Nothing(&'static str, bool),
}

/// Why a walk gave no authoritative answer.
#[derive(Debug)]
pub(crate) struct Failed {
    cause: DiscoveryFailure,
    detail: String,
    /// With [`DiscoveryFailure::RootUnreachable`]: a root address answered the walk's question
    /// with a message the walk could not take from a root server.
    unlike_a_root: bool,
    /// The question limit is used up: nothing more can be asked, so the failure ends the
    /// discovery also where a failure is otherwise passed over.
    exhausted: bool,
}

/// One discovery from the root.
pub(crate) struct Descent<'a, T> {
    engine: &'a Engine<T>,
    until: Until,
    /// Questions that may still be asked.
    budget: usize,
    /// The zone cuts seen so far, by wire name; the root is there from the start.
    cuts: HashMap<Vec<u8>, Cut>,
    /// The addresses established so far, by wire name and type code.
    known: HashMap<(Vec<u8>, u16), Vec<IpAddr>>,
    /// The names whose address lookup is under way, outermost first.
    resolving: Vec<Vec<u8>>,
}

impl<'a, T: Transport> Descent<'a, T> {
    /// A discovery that starts at `roots`, of which the addresses of the configured families
    /// are asked. The roots are the application's choice: no address policy applies to them.
    pub(crate) fn new(engine: &'a Engine<T>, roots: &[SocketAddr], until: Until) -> Self {
        let families = engine.config.ip_families;
        let hops = roots
            .iter()
            .filter(|root| wanted(families, root.ip()))
            .map(|root| Hop::Addr(*root))
            .collect();
        let mut cuts = HashMap::new();
        cuts.insert(
            ROOT.to_vec(),
            Cut {
                hops,
                names: Vec::new(),
                glue: Vec::new(),
                left_out: None,
            },
        );
        Descent {
            engine,
            until,
            budget: MAX_DESCENT_QUESTIONS,
            cuts,
            known: HashMap::new(),
            resolving: Vec::new(),
        }
    }

    /// The NS names of `zone` and the addresses of each in the configured families: steps 1
    /// to 3 of design section 8.12. An NS name with no address in those families has an empty
    /// list; an address that could not be established is an error, never a shorter list.
    ///
    /// The flag is true when the names are the zone's own NS set, given with authority, and
    /// false when they are the delegation's because no server of the zone gave that answer.
    /// Such a list describes a zone that does not answer at the moment: it is returned, and it
    /// is not kept in the cache.
    pub(crate) async fn run(
        mut self,
        zone: &DomainName,
    ) -> Result<(Vec<(TargetName, Vec<IpAddr>)>, bool), InspectorError> {
        self.servers_of_zone(zone, None).await
    }

    /// The zone `name` belongs to: the walk for `name SOA` goes down the delegations to the
    /// servers of the deepest zone cut at or above the name, and their answer names the zone.
    ///
    /// - The name has a SOA record: it is the apex.
    /// - A negative answer, for a name that does not exist as for one that has no SOA record
    ///   (a name inside the zone, an empty non-terminal): the zone is the owner of the SOA in
    ///   the authority section, when that owner is at or below the cut whose server answered
    ///   and above the name. This also tells a zone from its parent where one server answers
    ///   for both and no referral separates them.
    /// - The name is a CNAME, or the negative answer names no such zone: the name is not an
    ///   apex, and the question is asked for the name one label up, at most
    ///   [`MAX_ZONE_CLIMB`] times.
    ///
    /// When the walk ends at a delegated zone none of whose servers answers for it, that
    /// zone is the deepest one known to hold the name. It is returned with the failure of
    /// the walk, and [`Descent::servers_of_zone`] then takes the names of the delegation
    /// without asking those servers a second time.
    pub(crate) async fn enclosing(
        &mut self,
        name: &DomainName,
    ) -> Result<(DomainName, Option<Failed>), InspectorError> {
        let failure = |failed: &Failed| failed.error(name, &failed.detail);
        let mut current = TargetName::from(name).wire().to_vec();
        for _ in 0..=MAX_ZONE_CLIMB {
            match self.walk_from(&current, TYPE_SOA, 0).await {
                Ok(walked) => {
                    let hint = match &walked.found {
                        Found::Records(_) => ZoneHint::Apex,
                        Found::Cname(_) => ZoneHint::Above,
                        Found::Negative(_) => soa_zone(&walked.soa, &current),
                    };
                    let zone = match hint {
                        ZoneHint::Apex => Some(current.clone()),
                        // A server reached through the delegation of a cut does not speak
                        // for a zone above that cut.
                        ZoneHint::Zone(zone) if is_within(&zone, &walked.cut) => Some(zone),
                        _ => None,
                    };
                    match zone {
                        Some(zone) => {
                            return match owner_name(&zone) {
                                Some(zone) => Ok((zone, None)),
                                None => Err(InspectorError::no_servers(
                                    name,
                                    "the zone of the name has a name that cannot be a zone",
                                )),
                            };
                        }
                        None => match parent(&current) {
                            Some(above) => current = above.to_vec(),
                            None => break,
                        },
                    }
                }
                // Not when the walk ended for want of time or of questions: the servers were
                // then not all asked.
                Err(failed) if failed.exhausted || self.expired() => return Err(failure(&failed)),
                Err(failed) => {
                    let cut = self.deepest_cut(&current);
                    let delegated = self
                        .cuts
                        .get(&cut)
                        .is_some_and(|known| !known.names.is_empty());
                    return match owner_name(&cut) {
                        Some(zone) if delegated => Ok((zone, Some(failed))),
                        _ => Err(failure(&failed)),
                    };
                }
            }
        }
        Err(InspectorError::no_servers(
            name,
            &format!(
                "no SOA record was found for the name or for the {MAX_ZONE_CLIMB} names above it"
            ),
        ))
    }

    /// The NS names of `zone` and the addresses of each, as [`Descent::run`] describes them,
    /// after [`Descent::enclosing`] in the same discovery. With `unanswered`,
    /// the failure of a walk that already found that no server of the zone answers for it,
    /// the NS names are the delegation's and those servers are not asked for them again.
    pub(crate) async fn servers_of_zone(
        &mut self,
        zone: &DomainName,
        unanswered: Option<Failed>,
    ) -> Result<(Vec<(TargetName, Vec<IpAddr>)>, bool), InspectorError> {
        let apex = TargetName::from(zone).wire().to_vec();
        let (names, from_delegation) = self.zone_names(zone, &apex, unanswered).await?;
        if names.len() > MAX_NS_NAMES {
            return Err(InspectorError::TooManyNameServers {
                zone: zone.clone(),
                count: names.len(),
            });
        }
        let types = self.types();
        let mut found = Vec::with_capacity(names.len());
        for name in names {
            let mut addresses: Vec<IpAddr> = Vec::new();
            for rtype in &types {
                let ips = match self.addresses(name.wire(), *rtype, 0).await {
                    Ok(ips) => ips,
                    Err(failed) => {
                        // The names are the delegation's because no server of the zone answers
                        // for it; a name server inside the zone then has no server to give its
                        // address with authority either, and the delegation's glue is all
                        // there is to say where it is.
                        let glue = if from_delegation && !failed.exhausted && !self.expired() {
                            self.delegated_glue(&apex, name.wire(), *rtype)
                        } else {
                            None
                        };
                        match glue {
                            Some(ips) => ips,
                            None => return Err(address_failure(zone, &name, *rtype, failed)),
                        }
                    }
                };
                if ips.len() > MAX_ADDRESSES_PER_NAME {
                    return Err(InspectorError::TooManyNameServers {
                        zone: zone.clone(),
                        count: ips.len(),
                    });
                }
                addresses.extend(ips);
            }
            found.push((name, addresses));
        }
        Ok((found, !from_delegation))
    }

    /// True once the deadline of the call has passed. Questions are then no longer sent, so a
    /// walk that fails says nothing about the servers it did not ask.
    fn expired(&self) -> bool {
        self.until.is_some_and(|at| at <= Instant::now())
    }

    /// Step 1: the NS names of the zone, and whether they are the delegation's. The zone's own
    /// NS set, from a server that answers for it with authority, is what counts; when the zone
    /// is delegated and none of the delegated servers gives that answer, the names are those
    /// of the delegation, so that servers which do not answer for the zone are reported as
    /// rows instead of hiding behind an error.
    async fn zone_names(
        &mut self,
        zone: &DomainName,
        apex: &[u8],
        unanswered: Option<Failed>,
    ) -> Result<(Vec<TargetName>, bool), InspectorError> {
        let not_delegated = |detail: &str| {
            InspectorError::no_servers_because(zone, DiscoveryFailure::NotDelegated, detail)
        };
        let walked = match unanswered {
            Some(failed) => Err(failed),
            None => self.walk(apex, TYPE_NS, 0).await,
        };
        match walked {
            Ok(Found::Records(records)) => {
                // Every NS value must be readable: dropping one would shorten the list.
                let names: Result<Vec<TargetName>, _> = records
                    .iter()
                    .map(|data| TargetName::parse(data.as_str()))
                    .collect();
                match names {
                    Ok(names) => Ok((names, false)),
                    Err(_) => Err(InspectorError::no_servers(
                        zone,
                        "the NS set of the zone holds an unreadable value",
                    )),
                }
            }
            Ok(Found::Cname(_)) => Err(not_delegated(
                "an authoritative server answered that the name is a CNAME: it is not a zone",
            )),
            Ok(Found::Negative(kind)) => Err(not_delegated(&format!(
                "an authoritative server answered {kind} for the NS set: the name is not a \
                 delegated zone"
            ))),
            // Not when the walk ended for want of time or of questions: the servers of the
            // zone were then not all asked, and nothing is known about them.
            Err(failed) if failed.exhausted || self.expired() => {
                Err(failed.error(zone, &failed.detail))
            }
            Err(failed) => match self.cuts.get(apex) {
                Some(cut) if !cut.names.is_empty() => {
                    // The delegation becomes the result, so it has to be whole: what the
                    // zone's own NS set fails on, it fails on too.
                    match cut.left_out {
                        Some(LeftOut::Unreadable) => {
                            return Err(InspectorError::no_servers(
                                zone,
                                "no server of the zone answers for it, and its delegation \
                                 holds an NS value that cannot be read",
                            ));
                        }
                        Some(LeftOut::Names(count) | LeftOut::Addresses(count)) => {
                            return Err(InspectorError::TooManyNameServers {
                                zone: zone.clone(),
                                count,
                            });
                        }
                        None => {}
                    }
                    let mut names = cut.names.clone();
                    names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
                    Ok((names, true))
                }
                _ => Err(failed.error(zone, &failed.detail)),
            },
        }
    }

    /// The glue the delegation of the zone holds for one of its NS names, of one address type.
    /// `None` when it holds none for the name in any family: the address is then not known.
    fn delegated_glue(&self, apex: &[u8], name: &[u8], rtype: u16) -> Option<Vec<IpAddr>> {
        let cut = self.cuts.get(apex)?;
        let mut of_name = cut
            .glue
            .iter()
            .filter(|(owner, _)| owner == name)
            .peekable();
        of_name.peek()?;
        Some(
            of_name
                .map(|(_, ip)| *ip)
                .filter(|ip| ip.is_ipv4() == (rtype == TYPE_A))
                .collect(),
        )
    }

    /// The type codes of the address questions, per the configured families.
    fn types(&self) -> Vec<u16> {
        let families = self.engine.config.ip_families;
        let mut types = Vec::with_capacity(2);
        if families.wants_v4() {
            types.push(TYPE_A);
        }
        if families.wants_v6() {
            types.push(TYPE_AAAA);
        }
        types
    }

    /// The addresses of `name` of one type, from an authoritative answer: an empty list when
    /// the answer is that there are none. A CNAME is followed, each target from the deepest
    /// cut known for it.
    async fn addresses(
        &mut self,
        name: &[u8],
        rtype: u16,
        depth: usize,
    ) -> Result<Vec<IpAddr>, Failed> {
        let key = (name.to_vec(), rtype);
        if let Some(known) = self.known.get(&key) {
            return Ok(known.clone());
        }
        let mut current = name.to_vec();
        let mut seen: Vec<Vec<u8>> = vec![current.clone()];
        let ips = loop {
            match self.walk(&current, rtype, depth).await? {
                Found::Records(records) => {
                    let mut ips = Vec::with_capacity(records.len());
                    for data in &records {
                        let ip = data.as_str().parse::<IpAddr>().map_err(|_| {
                            Failed::other("an address record holds an unreadable value".to_owned())
                        })?;
                        ips.push(ip);
                    }
                    break ips;
                }
                Found::Negative(_) => break Vec::new(),
                Found::Cname(target) => {
                    if seen.len() > MAX_ANSWER_CNAME_LINKS {
                        return Err(Failed::other(format!(
                            "the CNAME chain of the name is longer than \
                             {MAX_ANSWER_CNAME_LINKS} links"
                        )));
                    }
                    current = target.wire().to_vec();
                    if seen.contains(&current) {
                        return Err(Failed::other(
                            "the CNAME chain of the name loops".to_owned(),
                        ));
                    }
                    seen.push(current.clone());
                }
            }
        };
        self.known.insert(key, ips.clone());
        Ok(ips)
    }

    /// The addresses to ask a name server at that a referral named without usable glue: its
    /// addresses in the configured families that the address policy accepts. Empty when they
    /// cannot be established, when the nesting limit is reached, or when the lookup of this
    /// very name is already under way further out; the caller then goes on to the next server.
    ///
    /// Boxed: the walk for the address may meet another server without glue.
    fn glueless<'s>(
        &'s mut self,
        name: TargetName,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Failed>> + Send + 's>> {
        Box::pin(async move {
            let wire = name.wire().to_vec();
            if depth >= MAX_GLUELESS_DEPTH || self.resolving.contains(&wire) {
                return Ok(Vec::new());
            }
            self.resolving.push(wire.clone());
            let allow_private = self.engine.config.allow_private_addresses;
            let mut servers = Vec::new();
            let mut exhausted = None;
            for rtype in self.types() {
                match self.addresses(&wire, rtype, depth + 1).await {
                    Ok(ips) => {
                        for ip in ips.into_iter().take(MAX_ADDRESSES_PER_NAME) {
                            if refusal(ip, allow_private).is_none() {
                                servers.push(SocketAddr::new(ip, DNS_PORT));
                            }
                        }
                    }
                    Err(failed) if failed.exhausted => {
                        exhausted = Some(failed);
                        break;
                    }
                    // This server is passed over; another one of the cut may do.
                    Err(_) => {}
                }
            }
            self.resolving.pop();
            match exhausted {
                Some(failed) => Err(failed),
                None => Ok(servers),
            }
        })
    }

    /// Asks for `rtype` at `name`, from the deepest cut known for the name down to a server
    /// that answers with authority.
    async fn walk(&mut self, name: &[u8], rtype: u16, depth: usize) -> Result<Found, Failed> {
        Ok(self.walk_from(name, rtype, depth).await?.found)
    }

    /// [`Descent::walk`], with the cut whose server answered and the SOA owners of the answer.
    ///
    /// At the root the walk gives up once [`ROOT_SILENT_LIMIT`] root servers have left the
    /// question without an answer; a walk that fails at the root for any reason other than the
    /// deadline of the call is noted for
    /// [`root_unreachable_ttl`](super::InspectorConfig::root_unreachable_ttl), and a root server
    /// that gives a referral or an authoritative answer the walk takes clears that note.
    async fn walk_from(&mut self, name: &[u8], rtype: u16, depth: usize) -> Result<Walked, Failed> {
        let ask = Ask {
            name: name.to_vec(),
            rtype,
            recursion: false,
        };
        let mut cut = self.deepest_cut(name);
        // Every round follows a referral to a cut strictly below `cut` and at or above `name`,
        // so there are at most as many rounds as the name has labels.
        loop {
            let hops = match self.cuts.get(&cut) {
                Some(known) => rotated(&known.hops),
                None => Vec::new(),
            };
            let mut outcomes: Vec<&'static str> = Vec::new();
            let mut referred: Option<Vec<u8>> = None;
            let mut silent = 0usize;
            // A server of the cut answered with a message the walk could not take.
            let mut answered = false;
            'hops: for hop in hops {
                let servers = match hop {
                    Hop::Addr(server) => vec![server],
                    Hop::Name(server) => self.glueless(server, depth).await?,
                };
                for server in servers {
                    let step = self.step(server, &ask, &cut).await?;
                    if cut == ROOT && !matches!(step, Step::Nothing(..)) {
                        // A root server answered: whatever was noted about the root is past.
                        self.engine.cache.forget_root_unreachable();
                    }
                    match step {
                        Step::Found(found, soa) => return Ok(Walked { found, soa, cut }),
                        Step::Referral(below, servers) => {
                            self.cuts.insert(below.clone(), servers);
                            referred = Some(below);
                            break 'hops;
                        }
                        Step::Nothing(kind, arrived) => {
                            if !outcomes.contains(&kind) {
                                outcomes.push(kind);
                            }
                            answered |= arrived;
                            if kind == Answer::Timeout.kind() {
                                silent += 1;
                            }
                            if cut == ROOT && silent >= ROOT_SILENT_LIMIT {
                                break 'hops;
                            }
                        }
                    }
                }
            }
            match referred {
                Some(below) => cut = below,
                None => {
                    let said = if outcomes.is_empty() {
                        format!(
                            "none of them has an address that can be asked{}",
                            self.refused_glue(&cut)
                        )
                    } else {
                        outcomes.join(", ")
                    };
                    let why = if outcomes.contains(&NOT_FROM_A_ROOT) {
                        "; an authoritative answer about a name below a top-level domain is not \
                         a root server's, as when the network answers DNS at the root's \
                         addresses itself"
                    } else {
                        ""
                    };
                    let detail = format!(
                        "no server of {} gave a usable referral or authoritative answer \
                         ({said}){why}",
                        shown(&cut)
                    );
                    let at_root = cut == ROOT;
                    // At the root, a message that arrived and was not taken is one a root
                    // server does not send: every question of a walk is about a name at or
                    // below a top-level domain, and a root server answers it with a referral
                    // or, for the root zone's own names, with authority (design section 8.12).
                    let unlike_a_root = at_root && answered;
                    if at_root && !self.expired() {
                        self.engine
                            .cache
                            .note_root_unreachable(&detail, unlike_a_root);
                    }
                    return Err(Failed {
                        cause: if at_root {
                            DiscoveryFailure::RootUnreachable
                        } else {
                            DiscoveryFailure::Other
                        },
                        detail,
                        unlike_a_root,
                        exhausted: false,
                    });
                }
            }
        }
    }

    /// One question to one server of `cut`. An authoritative answer from a server of the root
    /// that [`from_a_root`] does not accept is nothing to go on, like an answer without AA.
    async fn step(&mut self, server: SocketAddr, ask: &Ask, cut: &[u8]) -> Result<Step, Failed> {
        if self.budget == 0 {
            return Err(Failed {
                cause: DiscoveryFailure::Other,
                detail: format!("the discovery needs more than {MAX_DESCENT_QUESTIONS} questions"),
                unlike_a_root: false,
                exhausted: true,
            });
        }
        self.budget -= 1;
        let (classified, reply) = self
            .engine
            .ask_reply(
                server,
                ask,
                Mode::Server { require_aa: true },
                self.until,
                true,
            )
            .await;
        let soa = || {
            reply
                .as_ref()
                .map(|reply| reply.soa.clone())
                .unwrap_or_default()
        };
        let authoritative = matches!(
            classified.answer,
            Answer::Records { .. } | Answer::Cname(_) | Answer::NoData | Answer::NxDomain
        );
        if authoritative && cut == ROOT && !from_a_root(&ask.name, &classified.answer, &soa()) {
            return Ok(Step::Nothing(NOT_FROM_A_ROOT, true));
        }
        let arrived = reply.is_some();
        Ok(match classified.answer {
            Answer::Records { records, .. } => Step::Found(Found::Records(records), soa()),
            Answer::Cname(target) => Step::Found(Found::Cname(target), soa()),
            Answer::NoData => Step::Found(Found::Negative("NODATA"), soa()),
            Answer::NxDomain => Step::Found(Found::Negative("NXDOMAIN"), soa()),
            Answer::NotAuthoritative => {
                let allow_private = self.engine.config.allow_private_addresses;
                let families = self.engine.config.ip_families;
                match reply
                    .as_ref()
                    .and_then(|reply| delegation(reply, ask, cut, families, allow_private))
                {
                    Some((below, servers)) => Step::Referral(below, servers),
                    None => Step::Nothing("not_authoritative", arrived),
                }
            }
            other => Step::Nothing(other.kind(), arrived),
        })
    }

    /// What the address policy refused of the glue of `cut`, for the detail of a walk that
    /// found no server of the cut to ask; empty when it refused nothing.
    fn refused_glue(&self, cut: &[u8]) -> String {
        let allow_private = self.engine.config.allow_private_addresses;
        let mut reasons: Vec<&'static str> = Vec::new();
        let mut refused = 0usize;
        if let Some(known) = self.cuts.get(cut) {
            for (_, ip) in &known.glue {
                if let Some(reason) = refusal(*ip, allow_private) {
                    refused += 1;
                    if !reasons.contains(&reason.as_str()) {
                        reasons.push(reason.as_str());
                    }
                }
            }
        }
        if refused == 0 {
            return String::new();
        }
        format!(
            ": the address policy refused {refused} of their addresses ({}); \
             allow_private_addresses lifts the private ranges",
            reasons.join(", ")
        )
    }

    /// The deepest cut known that `name` is at or below; the root when no other is.
    fn deepest_cut(&self, name: &[u8]) -> Vec<u8> {
        self.cuts
            .keys()
            .filter(|cut| is_within(name, cut))
            .max_by_key(|cut| cut.len())
            .cloned()
            .unwrap_or_else(|| ROOT.to_vec())
    }
}

/// The error of a discovery that could not establish an address of a name server.
fn address_failure(
    zone: &DomainName,
    name: &TargetName,
    rtype: u16,
    failed: Failed,
) -> InspectorError {
    let cause = match failed.cause {
        // About the name server's name, not about the zone.
        DiscoveryFailure::NotDelegated => DiscoveryFailure::Other,
        cause => cause,
    };
    InspectorError::root_failure(
        zone,
        cause,
        &format!(
            "the {} address of name server {name} could not be established from the root: {}",
            RecordType::from_code(rtype),
            failed.detail
        ),
        failed.unlike_a_root,
    )
}

impl Failed {
    fn other(detail: String) -> Failed {
        Failed {
            cause: DiscoveryFailure::Other,
            detail,
            unlike_a_root: false,
            exhausted: false,
        }
    }

    /// The error of this failure for `zone`, with `detail`.
    fn error(&self, zone: &DomainName, detail: &str) -> InspectorError {
        InspectorError::root_failure(zone, self.cause, detail, self.unlike_a_root)
    }
}

/// True when addresses of the family of `ip` are asked.
fn wanted(families: IpFamilies, ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(_) => families.wants_v4(),
        IpAddr::V6(_) => families.wants_v6(),
    }
}

/// The servers of a cut in the order they are asked: the addresses from a random one on, so
/// that the first server of every list (`a.root-servers.net`, for one) does not take every
/// first question, then the names without glue.
fn rotated(hops: &[Hop]) -> Vec<Hop> {
    let (mut addresses, names): (Vec<Hop>, Vec<Hop>) = hops
        .iter()
        .cloned()
        .partition(|hop| matches!(hop, Hop::Addr(_)));
    if addresses.len() > 1 {
        let start = fastrand::usize(..addresses.len());
        addresses.rotate_left(start);
    }
    addresses.extend(names);
    addresses
}

/// The delegation in an answer without the AA flag from a server of `cut`: the cut it refers
/// to and that cut's servers. `None` when the answer is not a referral that leads from `cut`
/// toward the asked name.
///
/// A referral is an answer whose answer section is empty and whose authority section holds NS
/// records and no SOA (RFC 2308 section 2.1; RFC 1034 section 4.3.2, step 3b). The NS records
/// must share one owner, and that owner must be strictly below `cut` and at or above the asked
/// name: a referral upward, sideways or to the cut itself is a lame server, and following one
/// could loop.
///
/// Glue is taken from the additional section only for NS names at or below `cut`, the zone
/// of the server that answered (it has no say about names elsewhere), only in the configured
/// address families, and only where the address policy accepts the address: a referral must
/// not be able to point this process at a host of its own network. A name server left without
/// an address that way is kept by name.
fn delegation(
    reply: &Reply,
    ask: &Ask,
    cut: &[u8],
    families: IpFamilies,
    allow_private: bool,
) -> Option<(Vec<u8>, Cut)> {
    if !reply.referral || reply.rcode != 0 {
        return None;
    }
    let records: Vec<(&[u8], &[u8])> = reply
        .delegation
        .iter()
        .map(|(owner, target)| (owner.as_slice(), target.as_slice()))
        .collect();
    let below = records.first()?.0;
    if records.iter().any(|(owner, _)| *owner != below) {
        return None;
    }
    if below.len() <= cut.len() || !is_within(below, cut) || !is_within(&ask.name, below) {
        return None;
    }
    let mut names: Vec<TargetName> = Vec::new();
    let mut left_out: Option<LeftOut> = None;
    let mut distinct: Vec<&[u8]> = Vec::new();
    for (_, target) in &records {
        if !distinct.contains(target) {
            distinct.push(target);
        }
        // A name that cannot be read is one server less to ask on the way down.
        let Ok(target) = TargetName::from_wire(target) else {
            left_out = Some(LeftOut::Unreadable);
            continue;
        };
        if !names.contains(&target) && names.len() < MAX_NS_NAMES {
            names.push(target);
        }
    }
    if left_out.is_none() && distinct.len() > MAX_NS_NAMES {
        left_out = Some(LeftOut::Names(distinct.len()));
    }
    if names.is_empty() {
        return None;
    }
    let mut addresses: Vec<Hop> = Vec::new();
    let mut glueless: Vec<Hop> = Vec::new();
    let mut glue: Vec<(Vec<u8>, IpAddr)> = Vec::new();
    let mut seen: Vec<IpAddr> = Vec::new();
    for name in &names {
        let mut usable = 0usize;
        // Per family, as the address records of a name are counted.
        let (mut v4, mut v6) = (0usize, 0usize);
        if is_within(name.wire(), cut) {
            for (owner, ip) in &reply.glue {
                if owner.as_slice() != name.wire() || !wanted(families, *ip) {
                    continue;
                }
                let kept = if ip.is_ipv4() { &mut v4 } else { &mut v6 };
                *kept += 1;
                if *kept > MAX_ADDRESSES_PER_NAME {
                    if left_out.is_none() {
                        let all = reply
                            .glue
                            .iter()
                            .filter(|(other, address)| {
                                other == owner && address.is_ipv4() == ip.is_ipv4()
                            })
                            .count();
                        left_out = Some(LeftOut::Addresses(all));
                    }
                    continue;
                }
                glue.push((owner.clone(), *ip));
                if refusal(*ip, allow_private).is_some() {
                    continue;
                }
                usable += 1;
                if !seen.contains(ip) {
                    seen.push(*ip);
                    addresses.push(Hop::Addr(SocketAddr::new(*ip, DNS_PORT)));
                }
            }
        }
        if usable == 0 {
            glueless.push(Hop::Name(name.clone()));
        }
    }
    addresses.extend(glueless);
    Some((
        below.to_vec(),
        Cut {
            hops: addresses,
            names,
            glue,
            left_out,
        },
    ))
}

/// Whether an authoritative answer from a server of the root about `name` (a record set, a
/// CNAME, NODATA or NXDOMAIN; `soa` the owners of the SOA records in its authority section) is
/// one a root server gives (design section 8.12, "What a root server answers with authority").
///
/// A root server is authoritative for the root zone, which holds the root's own records and,
/// for each top-level domain, its delegation; and for the zones it serves beside it. So:
///
/// - The root and a top-level name (one label): any authoritative answer. A delegated
///   top-level domain is a referral; what a root server answers with authority about one is the
///   root zone's own data (the DS set), or the data of a top-level zone it serves itself.
/// - A name at or below `root-servers.net`: any authoritative answer. The root servers serve
///   the zone of their own names, and the walk needs their addresses from it to discover the
///   root zone itself.
/// - Any other name: only NXDOMAIN whose authority section holds the SOA of the root and nothing
///   else, which says that the name's top-level domain does not exist (RFC 2308 section 3: a
///   negative answer from an authoritative server carries the SOA of its zone).
///
/// Anything else (records, a CNAME or NODATA for a name below a top-level domain, an NXDOMAIN
/// with the SOA of another zone or without one) comes from something that answers DNS at the
/// address of a root server and holds data of its own, as a network that redirects port 53 to
/// a local resolver serving local zones does. Not covered: a name of more than one label
/// directly inside a top-level zone the root servers serve beside the root zone, such as `arpa`
/// where they serve it; such an answer is passed over too. Names below the delegations of such
/// a zone (`in-addr.arpa`, `ip6.arpa`) get referrals and are not affected.
fn from_a_root(name: &[u8], answer: &Answer, soa: &[Vec<u8>]) -> bool {
    if name == ROOT || parent(name) == Some(ROOT) || is_within(name, ROOT_SERVERS_NET) {
        return true;
    }
    matches!(answer, Answer::NxDomain) && !soa.is_empty() && soa.iter().all(|owner| owner == ROOT)
}

/// The wire name one label up; `None` for the root and for a name cut short.
fn parent(name: &[u8]) -> Option<&[u8]> {
    match name.split_first() {
        Some((&len, tail)) if len != 0 => tail.get(usize::from(len)..),
        _ => None,
    }
}

/// True when the wire name `name` is `zone` or below it.
pub(crate) fn is_within(name: &[u8], zone: &[u8]) -> bool {
    let mut rest = name;
    loop {
        if rest == zone {
            return true;
        }
        match rest.split_first() {
            Some((&len, tail)) if len != 0 => match tail.get(usize::from(len)..) {
                Some(next) => rest = next,
                None => return false,
            },
            _ => return false,
        }
    }
}

/// A cut as an error detail names it.
fn shown(cut: &[u8]) -> String {
    if cut == ROOT {
        return "the root".to_owned();
    }
    match TargetName::from_wire(cut) {
        Ok(name) => name.as_str().to_owned(),
        Err(_) => "a zone".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;
    use crate::inspector::exchange::Failure;
    use crate::inspector::testing::{
        Behavior, Fake, negative, nodata, nxdomain, ok, rec, referral_to, reply, soa,
    };
    use crate::inspector::{
        AddressRefusal, InspectorConfig, NameServer, NotAsked, NsDiscovery, NsSource,
    };

    fn server(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 53)
    }

    const ROOT: &str = "198.51.100.1";
    const ORG: &str = "198.51.100.10";
    const NET: &str = "198.51.100.11";
    const Z1: &str = "203.0.113.1";
    const Z2: &str = "203.0.113.2";

    fn config(roots: &[&str]) -> InspectorConfig {
        InspectorConfig {
            resolvers: Vec::new(),
            discovery: NsDiscovery::Iterative(roots.iter().map(|ip| server(ip)).collect()),
            ..InspectorConfig::default()
        }
    }

    fn engine(roots: &[&str]) -> Engine<Fake> {
        Engine::new(config(roots), Fake::default()).unwrap()
    }

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn ns(name: &str) -> Option<TargetName> {
        Some(TargetName::parse(name).unwrap())
    }

    fn ns_set(owner: &str, names: &[&str]) -> Result<Reply, Failure> {
        ok(names
            .iter()
            .map(|name| rec(owner, RecordType::NS, 300, name))
            .collect())
    }

    fn address(owner: &str, rtype: RecordType, ips: &[&str]) -> Result<Reply, Failure> {
        ok(ips.iter().map(|ip| rec(owner, rtype, 300, ip)).collect())
    }

    /// The root refers `example.org` to the servers of `org`.
    fn root_refers_to_org(e: &Engine<Fake>, asked: &str, rtype: RecordType) {
        e.transport.reply(
            server(ROOT),
            asked,
            rtype,
            referral_to("org", &[("a.nic.org", &[ORG])]),
        );
    }

    /// `example.org` with two name servers inside the zone, glue at the parent.
    fn in_zone(e: &Engine<Fake>) {
        root_refers_to_org(e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to(
                "example.org",
                &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
            ),
        );
        // The two servers of the zone answer alike, whichever is asked first.
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "example.org",
                RecordType::NS,
                ns_set("example.org", &["ns1.example.org.", "ns2.example.org."]),
            );
            e.transport.reply(
                server(z),
                "ns1.example.org",
                RecordType::A,
                address("ns1.example.org", RecordType::A, &[Z1]),
            );
            e.transport.reply(
                server(z),
                "ns2.example.org",
                RecordType::A,
                address("ns2.example.org", RecordType::A, &[Z2]),
            );
        }
    }

    /// `example.org` delegated to `ns1.example.net`, which the servers of `org` give no usable
    /// glue for: its address, 203.0.113.31, has to be found from the root.
    fn out_of_zone(e: &Engine<Fake>) {
        root_refers_to_org(e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            // The address is not the `org` servers' to give: `example.net` is not below `org`.
            referral_to("example.org", &[("ns1.example.net", &["203.0.113.66"])]),
        );
        e.transport.reply(
            server(ROOT),
            "ns1.example.net",
            RecordType::A,
            referral_to("net", &[("a.nic.net", &[NET])]),
        );
        e.transport.reply(
            server(NET),
            "ns1.example.net",
            RecordType::A,
            referral_to("example.net", &[("ns.example.net", &["203.0.113.30"])]),
        );
        e.transport.reply(
            server("203.0.113.30"),
            "ns1.example.net",
            RecordType::A,
            address("ns1.example.net", RecordType::A, &["203.0.113.31"]),
        );
    }

    fn asked(e: &Engine<Fake>) -> Vec<SocketAddr> {
        let mut servers: Vec<SocketAddr> = e
            .transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .map(|(server, _)| *server)
            .collect();
        servers.sort();
        servers.dedup();
        servers
    }

    fn cause(err: &InspectorError) -> DiscoveryFailure {
        match err {
            InspectorError::NoNameServers { cause, .. } => *cause,
            other => panic!("expected NoNameServers, got {other:?}"),
        }
    }

    fn detail(err: &InspectorError) -> &str {
        match err {
            InspectorError::NoNameServers { detail, .. } => detail,
            other => panic!("expected NoNameServers, got {other:?}"),
        }
    }

    #[test]
    fn a_wire_name_is_within_its_ancestors_only() {
        use crate::inspector::testing::wire;
        let within = |name: &str, zone: &str| is_within(&wire(name), &wire(zone));
        assert!(within("example.org", "example.org"));
        assert!(within("a.b.example.org", "example.org"));
        assert!(within("example.org", "org"));
        assert!(within("example.org", "."));
        assert!(within(".", "."));
        assert!(!within("org", "example.org"));
        assert!(!within("example.org", "example.net"));
        // A suffix of octets that is not a suffix of labels.
        assert!(!within("badexample.org", "example.org"));
        assert!(!within("example.org", "ample.org"));
        // A name cut short ends the walk without a match.
        assert!(!is_within(&[7, b'e', b'x'], &wire("org")));
    }

    #[tokio::test(start_paused = true)]
    async fn the_delegations_are_followed_from_the_root_to_the_zone() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(found.source(), NsSource::Iterative);
        assert_eq!(
            found.servers(),
            [
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::new(ns("ns2.example.org."), server(Z2)),
            ]
        );
        // The root, the servers of org, then the zone: its NS set and two addresses.
        assert_eq!(e.transport.total_calls(), 5);
        assert_eq!(e.transport.calls_of(RecordType::NS), 3);
        assert_eq!(e.transport.calls_of(RecordType::A), 2);
        let calls = e.transport.calls.lock().unwrap().clone();
        assert!(calls.iter().all(|(_, ask)| !ask.recursion), "{calls:?}");
        assert_eq!(calls[0].0, server(ROOT));
        assert_eq!(calls[1].0, server(ORG));
        assert!(
            calls[2..]
                .iter()
                .all(|(to, _)| [server(Z1), server(Z2)].contains(to)),
            "{calls:?}"
        );
        // The finished list is cached like any other.
        e.name_servers(&zone()).await.unwrap();
        assert_eq!(e.transport.total_calls(), 5);
        assert_eq!(e.cache.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_server_without_glue_is_found_from_the_root() {
        let e = engine(&[ROOT]);
        out_of_zone(&e);
        e.transport.reply(
            server("203.0.113.31"),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.net."]),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::new(
                ns("ns1.example.net."),
                server("203.0.113.31")
            )]
        );
        // Two questions down to the delegation, three for the address of its server, one to
        // that server; the address is known by then and is not asked for again.
        assert_eq!(e.transport.total_calls(), 6);
        // Glue for a name outside the referring server's zone is not used.
        assert!(!asked(&e).contains(&server("203.0.113.66")));
    }

    #[tokio::test(start_paused = true)]
    async fn glue_goes_through_the_address_policy() {
        let delegate = |e: &Engine<Fake>| {
            root_refers_to_org(e, "example.org", RecordType::NS);
            e.transport.reply(
                server(ORG),
                "example.org",
                RecordType::NS,
                referral_to(
                    "example.org",
                    &[("ns1.example.org", &["10.0.0.1", "127.0.0.1"])],
                ),
            );
        };
        // By default neither address is asked. The delegation still says where the server is,
        // so the zone has rows that are not asked, with the reason, as through resolvers.
        let e = engine(&[ROOT]);
        delegate(&e);
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                NameServer::unasked(
                    ns("ns1.example.org."),
                    Some(server("10.0.0.1")),
                    NotAsked::AddressRefused(AddressRefusal::Private)
                ),
                NameServer::unasked(
                    ns("ns1.example.org."),
                    Some(server("127.0.0.1")),
                    NotAsked::AddressRefused(AddressRefusal::Loopback)
                ),
            ]
        );
        assert_eq!(asked(&e), vec![server(ROOT), server(ORG)]);

        // With private addresses allowed the private one is asked; loopback never is.
        let mut allowing = config(&[ROOT]);
        allowing.allow_private_addresses = true;
        let e = Engine::new(allowing, Fake::default()).unwrap();
        delegate(&e);
        e.transport.reply(
            server("10.0.0.1"),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.org."]),
        );
        e.transport.reply(
            server("10.0.0.1"),
            "ns1.example.org",
            RecordType::A,
            address("ns1.example.org", RecordType::A, &["10.0.0.1"]),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::new(ns("ns1.example.org."), server("10.0.0.1"))]
        );
        assert!(!asked(&e).contains(&server("127.0.0.1")));
    }

    #[tokio::test(start_paused = true)]
    async fn no_usable_answer_from_any_root_is_root_unreachable() {
        // Silent roots: each costs one query timeout.
        let e = engine(&[ROOT, "198.51.100.2"]);
        for root in [ROOT, "198.51.100.2"] {
            e.transport
                .on(server(root), "example.org", RecordType::NS, Behavior::Hang);
        }
        let started = Instant::now();
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert!(detail(&err).contains("the root"), "{err:?}");
        assert!(detail(&err).contains("timeout"), "{err:?}");
        assert!(err.is_retryable());
        assert_eq!(e.transport.total_calls(), 2);
        assert_eq!(e.cache.len(), 0);

        // Something that answers at the root's address like a resolver, as in a network that
        // intercepts DNS, is not a root server either: its answer is not followed.
        let e = engine(&[ROOT]);
        e.transport.reply(
            server(ROOT),
            "example.org",
            RecordType::NS,
            Ok(reply(
                0,
                false,
                vec![rec("example.org", RecordType::NS, 300, "ns1.example.org.")],
            )),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert!(detail(&err).contains("not_authoritative"), "{err:?}");
        assert_eq!(e.transport.total_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_root_that_fails_is_passed_over() {
        let e = engine(&[ROOT, "198.51.100.2"]);
        in_zone(&e);
        e.transport.reply(
            server("198.51.100.2"),
            "example.org",
            RecordType::NS,
            Ok(reply(2, false, Vec::new())),
        );
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 2);
        // Whichever root was asked first, the one that works was asked.
        assert!(asked(&e).contains(&server(ROOT)));
    }

    #[tokio::test(start_paused = true)]
    async fn an_authoritative_negative_answer_means_the_name_is_not_a_zone() {
        for negative in [nxdomain(), nodata()] {
            let e = engine(&[ROOT]);
            root_refers_to_org(&e, "example.org", RecordType::NS);
            e.transport
                .reply(server(ORG), "example.org", RecordType::NS, negative);
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::NotDelegated, "{err:?}");
            assert!(!err.is_retryable());
            assert_eq!(e.transport.total_calls(), 2);
            assert_eq!(e.cache.len(), 0);
        }
        // A name that is a CNAME is not a zone.
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            ok(vec![rec(
                "example.org",
                RecordType::CNAME,
                300,
                "example.net.",
            )]),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::NotDelegated, "{err:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_referral_that_does_not_lead_toward_the_name_is_not_followed() {
        // Sideways, to the same cut, upward, and to a cut below the asked name.
        for cut in ["com", "org", ".", "sub.example.org"] {
            let e = engine(&[ROOT]);
            root_refers_to_org(&e, "example.org", RecordType::NS);
            e.transport.reply(
                server(ORG),
                "example.org",
                RecordType::NS,
                referral_to(cut, &[("ns.example.com", &["203.0.113.9"])]),
            );
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::Other, "{cut}: {err:?}");
            assert!(detail(&err).contains("no server of org."), "{cut}: {err:?}");
            assert_eq!(e.transport.total_calls(), 2, "{cut}");
            assert_eq!(asked(&e), vec![server(ROOT), server(ORG)], "{cut}");
        }
        // NS records of two owners in one referral are not a delegation.
        let e = engine(&[ROOT]);
        let mut mixed = referral_to("org", &[("a.nic.org", &[ORG])]).unwrap();
        mixed.delegation.push((
            crate::inspector::testing::wire("example.org"),
            crate::inspector::testing::wire("ns.example.org"),
        ));
        e.transport
            .reply(server(ROOT), "example.org", RecordType::NS, Ok(mixed));
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert_eq!(e.transport.total_calls(), 1);
    }

    /// Design section 8.12: an answer without AA that holds the delegation's NS records in the
    /// answer section is not a referral and is not followed, also when the authority section
    /// and the glue name the same servers. A resolver that intercepts the root's addresses
    /// answers in that shape.
    #[tokio::test(start_paused = true)]
    async fn ns_records_in_the_answer_section_without_aa_are_not_a_referral() {
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        // What the exchange reads from such an answer: records, so no referral shape.
        let mut answer = reply(
            0,
            false,
            vec![
                rec("example.org", RecordType::NS, 300, "ns1.example.org."),
                rec("example.org", RecordType::NS, 300, "ns2.example.org."),
            ],
        );
        for (ns, ip) in [("ns1.example.org", Z1), ("ns2.example.org", Z2)] {
            answer.delegation.push((
                crate::inspector::testing::wire("example.org"),
                crate::inspector::testing::wire(ns),
            ));
            answer
                .glue
                .push((crate::inspector::testing::wire(ns), ip.parse().unwrap()));
        }
        assert!(!answer.referral);
        e.transport
            .reply(server(ORG), "example.org", RecordType::NS, Ok(answer));
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other, "{err:?}");
        assert!(detail(&err).contains("no server of org."), "{err:?}");
        // Neither server named in that answer was asked.
        assert_eq!(e.transport.total_calls(), 2);
        assert_eq!(asked(&e), vec![server(ROOT), server(ORG)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_delegation_whose_servers_do_not_answer_for_the_zone_is_still_a_list() {
        let refused = || Ok(reply(5, false, Vec::new()));
        // The name server is elsewhere, alive, and does not serve the zone.
        let e = engine(&[ROOT]);
        out_of_zone(&e);
        e.transport.reply(
            server("203.0.113.31"),
            "example.org",
            RecordType::NS,
            refused(),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::new(
                ns("ns1.example.net."),
                server("203.0.113.31")
            )]
        );
        // A list for a zone that does not answer is not kept: the next call looks again.
        assert_eq!(e.cache.len(), 0);

        // The name servers are inside the zone and none of them answers for it: nobody can
        // give their addresses with authority, and the glue of the delegation says where
        // they are.
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to(
                "example.org",
                &[("ns2.example.org", &[Z2]), ("ns1.example.org", &[Z1])],
            ),
        );
        for z in [Z1, Z2] {
            for (name, rtype) in [
                ("example.org", RecordType::NS),
                ("ns1.example.org", RecordType::A),
                ("ns2.example.org", RecordType::A),
            ] {
                e.transport.reply(server(z), name, rtype, refused());
            }
        }
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::new(ns("ns2.example.org."), server(Z2)),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_address_that_cannot_be_established_fails_the_discovery() {
        // The zone answers for itself and names a server whose own zone does not answer.
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns1.example.org", &[Z1])]),
        );
        e.transport.reply(
            server(Z1),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.org.", "ns.example.net."]),
        );
        e.transport.reply(
            server(Z1),
            "ns1.example.org",
            RecordType::A,
            address("ns1.example.org", RecordType::A, &[Z1]),
        );
        e.transport.reply(
            server(ROOT),
            "ns.example.net",
            RecordType::A,
            Ok(reply(2, false, Vec::new())),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert!(detail(&err).contains("ns.example.net."), "{err:?}");
        assert!(detail(&err).contains("servfail"), "{err:?}");
        assert_eq!(e.cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_there_is_no_address_is_a_row_not_asked() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        for z in [Z1, Z2] {
            e.transport
                .reply(server(z), "ns2.example.org", RecordType::A, nodata());
        }
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::unasked(ns("ns2.example.org."), None, NotAsked::NoAddress),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_cname_at_a_name_servers_name_is_followed() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "ns2.example.org",
                RecordType::A,
                ok(vec![rec(
                    "ns2.example.org",
                    RecordType::CNAME,
                    300,
                    "real.example.org.",
                )]),
            );
            e.transport.reply(
                server(z),
                "real.example.org",
                RecordType::A,
                address("real.example.org", RecordType::A, &["203.0.113.7"]),
            );
        }
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers[1],
            NameServer::new(ns("ns2.example.org."), server("203.0.113.7"))
        );

        // A chain that loops is an address that cannot be established.
        let e = engine(&[ROOT]);
        in_zone(&e);
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "ns2.example.org",
                RecordType::A,
                ok(vec![rec(
                    "ns2.example.org",
                    RecordType::CNAME,
                    300,
                    "ns2.example.org.",
                )]),
            );
        }
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(detail(&err).contains("loops"), "{err:?}");
    }

    /// The servers of `example.org` are named under `example.net` and the reverse, and no
    /// parent gives glue: nothing can be asked, and the discovery ends instead of going round.
    #[tokio::test(start_paused = true)]
    async fn two_zones_that_name_each_others_servers_without_glue_end_the_discovery() {
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns.example.net", &[])]),
        );
        e.transport.reply(
            server(ROOT),
            "ns.example.net",
            RecordType::A,
            referral_to("net", &[("a.nic.net", &[NET])]),
        );
        e.transport.reply(
            server(NET),
            "ns.example.net",
            RecordType::A,
            referral_to("example.net", &[("ns.example.org", &[])]),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other, "{err:?}");
        assert!(detail(&err).contains("ns.example.net."), "{err:?}");
        // The four questions that could be asked, each once.
        assert_eq!(e.transport.total_calls(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn the_number_of_questions_is_bounded() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        let mut descent = Descent::new(&e, &[server(ROOT)], None);
        descent.budget = 3;
        let err = descent.run(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other);
        assert!(detail(&err).contains("more than 160 questions"), "{err:?}");
        assert_eq!(e.transport.total_calls(), 3);
        // With exactly the five it needs, it succeeds.
        let e = engine(&[ROOT]);
        in_zone(&e);
        let mut descent = Descent::new(&e, &[server(ROOT)], None);
        descent.budget = 5;
        let (found, authoritative) = descent.run(&zone()).await.unwrap();
        assert_eq!(found.len(), 2);
        assert!(authoritative);
    }

    #[tokio::test(start_paused = true)]
    async fn more_than_sixteen_ns_names_fail_before_any_address_lookup() {
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        let names: Vec<String> = (0..17).map(|i| format!("ns{i}.example.net.")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &refs),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(
            matches!(err, InspectorError::TooManyNameServers { count: 17, .. }),
            "{err:?}"
        );
        assert_eq!(e.transport.calls_of(RecordType::A), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_address_families_decide_which_servers_are_asked() {
        const ROOT6: &str = "2001:db8::1";
        const ORG6: &str = "2001:db8::10";
        const Z6: &str = "2001:db8::21";
        let mut v6 = config(&[ROOT, ROOT6]);
        v6.ip_families = IpFamilies::V6;
        let e = Engine::new(v6, Fake::default()).unwrap();
        e.transport.reply(
            server(ROOT6),
            "example.org",
            RecordType::NS,
            referral_to("org", &[("a.nic.org", &[ORG, ORG6])]),
        );
        e.transport.reply(
            server(ORG6),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns1.example.org", &[Z1, Z6])]),
        );
        e.transport.reply(
            server(Z6),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.org."]),
        );
        e.transport.reply(
            server(Z6),
            "ns1.example.org",
            RecordType::AAAA,
            address("ns1.example.org", RecordType::AAAA, &[Z6]),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::new(ns("ns1.example.org."), server(Z6))]
        );
        assert_eq!(asked(&e), vec![server(ROOT6), server(ORG6), server(Z6)]);
        assert_eq!(e.transport.calls_of(RecordType::A), 0);

        // With IPv4 only, the default, nothing is sent to an IPv6 address.
        let e = engine(&[ROOT, ROOT6]);
        in_zone(&e);
        e.name_servers(&zone()).await.unwrap();
        assert!(asked(&e).iter().all(SocketAddr::is_ipv4));
        assert_eq!(e.transport.calls_of(RecordType::AAAA), 0);
    }

    /// A deadline that passes while the servers of the zone are being asked ends the discovery
    /// as timed out: the delegation's names are not taken for a list, because the servers were
    /// not given their time.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_does_not_turn_slow_servers_into_a_delegation_list() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        for z in [Z1, Z2] {
            e.transport
                .on(server(z), "example.org", RecordType::NS, Behavior::Hang);
        }
        let err = e
            .discovery(&zone(), Some(Instant::now() + Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::TimedOut, "{err:?}");
        // Without a deadline both servers are waited for, and then the delegation is the list.
        let started = Instant::now();
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(servers.len(), 2);
        assert_eq!(e.cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_of_a_call_ends_a_discovery_from_the_root() {
        let e = engine(&[ROOT]);
        e.transport
            .on(server(ROOT), "example.org", RecordType::NS, Behavior::Hang);
        let started = Instant::now();
        let err = e
            .discovery(&zone(), Some(Instant::now() + Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert_eq!(cause(&err), DiscoveryFailure::TimedOut);
        assert!(detail(&err).contains("deadline"), "{err:?}");
        assert_eq!(e.cache.len(), 0);
    }

    // -----------------------------------------------------------------------------------------
    // The zone of a name (design section 8.13)

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    /// The way down to `example.org` for the question `asked SOA`: the root and the servers
    /// of `org` refer, and the two servers of the zone answer with `answer`.
    fn soa_path(e: &Engine<Fake>, asked: &str, answer: &Result<Reply, Failure>) {
        root_refers_to_org(e, asked, RecordType::SOA);
        e.transport.reply(
            server(ORG),
            asked,
            RecordType::SOA,
            referral_to(
                "example.org",
                &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
            ),
        );
        for z in [Z1, Z2] {
            e.transport
                .reply(server(z), asked, RecordType::SOA, answer.clone());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_zone_of_a_name_is_named_by_the_servers_the_delegations_lead_to() {
        let apex = ok(vec![soa("example.org")]);
        for (asked, answer) in [
            // The apex itself.
            ("example.org", apex),
            // A name with records, and an empty non-terminal: no SOA there.
            ("www.example.org", negative("example.org", true, true)),
            ("empty.example.org", negative("example.org", true, true)),
            // A name that does not exist, also several labels down.
            ("nope.example.org", negative("example.org", false, true)),
            ("a.b.c.example.org", negative("example.org", false, true)),
        ] {
            let e = engine(&[ROOT]);
            in_zone(&e);
            soa_path(&e, asked, &answer);
            let found = e.discovery_of(&name(asked), None).await.unwrap();
            assert_eq!(found.zone(), &zone(), "{asked}");
            assert_eq!(found.source(), NsSource::Iterative);
            assert_eq!(
                found.servers(),
                [
                    NameServer::new(ns("ns1.example.org."), server(Z1)),
                    NameServer::new(ns("ns2.example.org."), server(Z2)),
                ],
                "{asked}"
            );
            // Three questions down to the answer that names the zone, then the zone's NS set
            // and two addresses from its own servers: one question more than for a known zone.
            assert_eq!(e.transport.total_calls(), 6, "{asked}");
            assert_eq!(e.transport.calls_of(RecordType::SOA), 3, "{asked}");
            // The zone of the name and the list are cached: nothing more is asked, for the
            // name or for the zone.
            let again = e.discovery_of(&name(asked), None).await.unwrap();
            assert_eq!(again, found);
            e.discovery(&zone(), None).await.unwrap();
            assert_eq!(e.transport.total_calls(), 6, "{asked}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_below_a_delegated_child_zone_belongs_to_the_child() {
        const CHILD: &str = "203.0.113.50";
        let asked = "www.sub.example.org";
        let child_servers = |e: &Engine<Fake>| {
            e.transport.reply(
                server(CHILD),
                "sub.example.org",
                RecordType::NS,
                ns_set("sub.example.org", &["ns.sub.example.org."]),
            );
            e.transport.reply(
                server(CHILD),
                "ns.sub.example.org",
                RecordType::A,
                address("ns.sub.example.org", RecordType::A, &[CHILD]),
            );
        };
        // The servers of the parent refer to the child, whose server names the zone.
        let e = engine(&[ROOT]);
        soa_path(
            &e,
            asked,
            &referral_to("sub.example.org", &[("ns.sub.example.org", &[CHILD])]),
        );
        e.transport.reply(
            server(CHILD),
            asked,
            RecordType::SOA,
            negative("sub.example.org", true, true),
        );
        child_servers(&e);
        let found = e.discovery_of(&name(asked), None).await.unwrap();
        assert_eq!(found.zone(), &name("sub.example.org"));
        assert_eq!(
            found.servers(),
            [NameServer::new(ns("ns.sub.example.org."), server(CHILD))]
        );

        // One server answers for parent and child, so no referral separates them: the SOA
        // of the answer still names the child.
        let e = engine(&[ROOT]);
        soa_path(&e, asked, &negative("sub.example.org", false, true));
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "sub.example.org",
                RecordType::NS,
                ns_set("sub.example.org", &["ns.sub.example.org."]),
            );
            e.transport.reply(
                server(z),
                "ns.sub.example.org",
                RecordType::A,
                address("ns.sub.example.org", RecordType::A, &[CHILD]),
            );
        }
        let found = e.discovery_of(&name(asked), None).await.unwrap();
        assert_eq!(found.zone(), &name("sub.example.org"));
    }

    #[tokio::test(start_paused = true)]
    async fn a_cname_is_not_an_apex_and_the_zone_is_found_one_label_up() {
        // The SOA in the authority section of a CNAME answer may describe the zone of the
        // target: it is not read.
        let mut alias = ok(vec![rec(
            "alias.example.org",
            RecordType::CNAME,
            300,
            "x.example.net.",
        )])
        .unwrap();
        alias
            .soa
            .push(crate::inspector::testing::wire("example.net"));
        let e = engine(&[ROOT]);
        in_zone(&e);
        soa_path(&e, "alias.example.org", &Ok(alias));
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "example.org",
                RecordType::SOA,
                ok(vec![soa("example.org")]),
            );
        }
        let found = e
            .discovery_of(&name("alias.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(e.transport.calls_of(RecordType::SOA), 4);

        // An authoritative negative answer without a SOA record names no zone either.
        let e = engine(&[ROOT]);
        in_zone(&e);
        soa_path(&e, "www.example.org", &nodata());
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "example.org",
                RecordType::SOA,
                ok(vec![soa("example.org")]),
            );
        }
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());

        // A SOA of a zone above the cut whose server answered is not that server's to give.
        let e = engine(&[ROOT]);
        in_zone(&e);
        soa_path(&e, "www.example.org", &negative("org", false, true));
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "example.org",
                RecordType::SOA,
                ok(vec![soa("example.org")]),
            );
        }
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_under_a_top_level_domain_that_does_not_exist_belongs_to_the_root_zone() {
        let e = engine(&[ROOT]);
        e.transport.reply(
            server(ROOT),
            "www.nope",
            RecordType::SOA,
            negative(".", false, true),
        );
        e.transport.reply(
            server(ROOT),
            ".",
            RecordType::NS,
            ns_set(".", &["a.root-servers.net."]),
        );
        e.transport.reply(
            server(ROOT),
            "a.root-servers.net",
            RecordType::A,
            address("a.root-servers.net", RecordType::A, &[ROOT]),
        );
        let found = e.discovery_of(&name("www.nope"), None).await.unwrap();
        assert!(found.zone().is_root());
        assert_eq!(
            found.servers(),
            [NameServer::new(ns("a.root-servers.net."), server(ROOT))]
        );
    }

    /// The delegation of the deepest cut leads to servers that do not answer: that zone is
    /// the result, with the delegation's servers, and they are not asked a second time for
    /// its NS set.
    #[tokio::test(start_paused = true)]
    async fn a_delegated_zone_that_does_not_answer_is_still_the_zone_of_the_name() {
        let e = engine(&[ROOT]);
        soa_path(&e, "www.example.org", &Ok(reply(5, false, Vec::new())));
        for z in [Z1, Z2] {
            for host in ["ns1.example.org", "ns2.example.org"] {
                e.transport.reply(
                    server(z),
                    host,
                    RecordType::A,
                    Ok(reply(5, false, Vec::new())),
                );
            }
        }
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(
            found.servers(),
            [
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::new(ns("ns2.example.org."), server(Z2)),
            ]
        );
        assert_eq!(e.transport.calls_of(RecordType::NS), 0);
        assert_eq!(e.transport.calls_of(RecordType::SOA), 4);
        // Not kept: the next call looks again.
        assert_eq!(e.cache.len(), 0);
        let calls = e.transport.total_calls();
        e.discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert!(e.transport.total_calls() > calls);
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_of_a_call_ends_the_search_for_a_zone() {
        let e = engine(&[ROOT]);
        e.transport.on(
            server(ROOT),
            "www.example.org",
            RecordType::SOA,
            Behavior::Hang,
        );
        let started = Instant::now();
        let err = e
            .discovery_of(
                &name("www.example.org"),
                Some(Instant::now() + Duration::from_secs(1)),
            )
            .await
            .unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(1));
        assert_eq!(cause(&err), DiscoveryFailure::TimedOut);
        assert!(
            matches!(&err, InspectorError::NoNameServers { zone, .. } if *zone == name("www.example.org"))
        );
    }

    /// A cut all of whose glue the address policy refuses: the servers below it cannot be
    /// reached, and the result says why instead of hiding it.
    #[tokio::test(start_paused = true)]
    async fn a_cut_whose_addresses_are_all_refused_says_so() {
        let refer = |e: &Engine<Fake>, asked: &str, rtype: RecordType| {
            e.transport.reply(
                server(ROOT),
                asked,
                rtype,
                referral_to("org", &[("a.nic.org", &["10.0.0.1"])]),
            );
        };
        // For a known zone below the cut: the error names the policy and the switch.
        let e = engine(&[ROOT]);
        refer(&e, "example.org", RecordType::NS);
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(detail(&err).contains("address policy refused 1"), "{err:?}");
        assert!(detail(&err).contains("private"), "{err:?}");
        assert!(detail(&err).contains("allow_private_addresses"), "{err:?}");
        assert_eq!(asked(&e), vec![server(ROOT)]);

        // For the zone of a name: the deepest zone that can be established is the cut itself,
        // with its server as a row that is not asked and the reason.
        let e = engine(&[ROOT]);
        refer(&e, "www.example.org", RecordType::SOA);
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &name("org"));
        assert_eq!(
            found.servers(),
            [NameServer::unasked(
                ns("a.nic.org."),
                Some(server("10.0.0.1")),
                NotAsked::AddressRefused(AddressRefusal::Private)
            )]
        );
        assert_eq!(asked(&e), vec![server(ROOT)]);
    }

    // -----------------------------------------------------------------------------------------
    // A root that cannot be reached

    #[tokio::test(start_paused = true)]
    async fn two_silent_root_servers_end_the_walk_and_the_others_are_not_waited_for() {
        let roots = [
            "198.51.100.1",
            "198.51.100.2",
            "198.51.100.3",
            "198.51.100.4",
        ];
        let e = engine(&roots);
        for root in roots {
            e.transport
                .on(server(root), "example.org", RecordType::NS, Behavior::Hang);
        }
        let started = Instant::now();
        let err = e.name_servers(&zone()).await.unwrap_err();
        // Two query timeouts, inside the discovery timeout: the cause is the root, not time.
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert_eq!(e.transport.total_calls(), 2);

        // Root servers that answer something unusable cost no time and are all asked.
        let e = engine(&roots);
        for root in roots {
            e.transport.reply(
                server(root),
                "example.org",
                RecordType::NS,
                Ok(reply(2, false, Vec::new())),
            );
        }
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert_eq!(e.transport.total_calls(), 4);
    }

    fn remembered(err: &InspectorError) -> Option<Duration> {
        match err {
            InspectorError::NoNameServers { remembered, .. } => *remembered,
            other => panic!("expected NoNameServers, got {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_unreachable_root_is_remembered_for_the_configured_time() {
        let mut remembering = config(&[ROOT]);
        remembering.root_unreachable_ttl = Duration::from_secs(60);
        let e = Engine::new(remembering, Fake::default()).unwrap();
        for asked in ["example.org", "example.net"] {
            e.transport
                .on(server(ROOT), asked, RecordType::NS, Behavior::Hang);
        }
        e.transport.on(
            server(ROOT),
            "www.example.net",
            RecordType::SOA,
            Behavior::Hang,
        );
        // The first discovery pays the timeout and establishes the failure itself.
        let started = Instant::now();
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(3));
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert_eq!(remembered(&err), None);
        assert_eq!(e.transport.total_calls(), 1);

        // For a minute every discovery from the root fails at once, of any zone and of the
        // zone of any name, with nothing sent, and says that it was remembered.
        tokio::time::advance(Duration::from_secs(20)).await;
        let started = Instant::now();
        let err = e.name_servers(&name("example.net")).await.unwrap_err();
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
        assert_eq!(remembered(&err), Some(Duration::from_secs(20)));
        assert!(detail(&err).contains("20 s ago"), "{err:?}");
        assert!(err.is_retryable());
        let err = e
            .discovery_of(&name("www.example.net"), None)
            .await
            .unwrap_err();
        assert_eq!(remembered(&err), Some(Duration::from_secs(20)));
        assert_eq!(e.transport.total_calls(), 1);

        // After that the root is asked again; a root that answers now is believed.
        tokio::time::advance(Duration::from_secs(40)).await;
        in_zone(&e);
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_remembered_by_default_or_of_a_discovery_the_deadline_ended() {
        // The default: every discovery asks the root again.
        let e = engine(&[ROOT]);
        e.transport
            .on(server(ROOT), "example.org", RecordType::NS, Behavior::Hang);
        for _ in 0..2 {
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
            assert_eq!(remembered(&err), None);
        }
        assert_eq!(e.transport.total_calls(), 2);

        // A deadline that cut the question says nothing about the root.
        let mut remembering = config(&[ROOT]);
        remembering.root_unreachable_ttl = Duration::from_secs(60);
        let e = Engine::new(remembering, Fake::default()).unwrap();
        e.transport
            .on(server(ROOT), "example.org", RecordType::NS, Behavior::Hang);
        let err = e
            .discovery(&zone(), Some(Instant::now() + Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::TimedOut);
        in_zone(&e);
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 2);

        // A list still in the cache is returned while the root is remembered as unreachable.
        e.transport
            .on(server(ROOT), "example.net", RecordType::NS, Behavior::Hang);
        let err = e.name_servers(&name("example.net")).await.unwrap_err();
        assert_eq!(remembered(&err), None);
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 2);
        let err = e.name_servers(&name("example.net")).await.unwrap_err();
        assert!(remembered(&err).is_some());
    }

    // -----------------------------------------------------------------------------------------
    // The delegation as the result

    /// The delegation of `example.org` as the servers of `org` give it, to servers that do
    /// not answer for the zone (the fake has no entry for them).
    fn delegated_only(e: &Engine<Fake>, referral: Result<Reply, Failure>) {
        root_refers_to_org(e, "example.org", RecordType::NS);
        e.transport
            .reply(server(ORG), "example.org", RecordType::NS, referral);
    }

    #[tokio::test(start_paused = true)]
    async fn a_list_taken_from_the_delegation_says_so() {
        let e = engine(&[ROOT]);
        delegated_only(
            &e,
            referral_to(
                "example.org",
                &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
            ),
        );
        let found = e.discovery(&zone(), None).await.unwrap();
        assert!(found.from_delegation());
        assert_eq!(found.servers().len(), 2);
        // The zone of a name found the same way carries the flag too.
        soa_path(&e, "www.example.org", &Ok(reply(5, false, Vec::new())));
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert!(found.from_delegation());

        // The zone's own NS set does not.
        let e = engine(&[ROOT]);
        in_zone(&e);
        assert!(!e.discovery(&zone(), None).await.unwrap().from_delegation());
        // Nor the same list from the cache.
        assert!(!e.discovery(&zone(), None).await.unwrap().from_delegation());
    }

    /// What the zone's own NS set fails on, the delegation that stands in for it fails on
    /// too: it is never returned shortened.
    #[tokio::test(start_paused = true)]
    async fn a_delegation_that_was_not_read_whole_is_not_a_list() {
        // Seventeen NS names.
        let hosts: Vec<String> = (0..17).map(|i| format!("ns{i}.example.org")).collect();
        let ips: Vec<String> = (0..17).map(|i| format!("203.0.113.{}", i + 1)).collect();
        let glue: Vec<[&str; 1]> = ips.iter().map(|ip| [ip.as_str()]).collect();
        let servers: Vec<(&str, &[&str])> = hosts
            .iter()
            .zip(&glue)
            .map(|(host, ip)| (host.as_str(), ip.as_slice()))
            .collect();
        let e = engine(&[ROOT]);
        delegated_only(&e, referral_to("example.org", &servers));
        let err = e.discovery(&zone(), None).await.unwrap_err();
        assert!(
            matches!(err, InspectorError::TooManyNameServers { count: 17, .. }),
            "{err:?}"
        );
        // Within the limit it is a list. (Eight names: every address walk asks every silent
        // server of the cut, and sixteen of them would use up the questions of one discovery.)
        let e = engine(&[ROOT]);
        delegated_only(&e, referral_to("example.org", &servers[..8]));
        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(found.servers().len(), 8);
        assert!(found.from_delegation());

        // An NS value that cannot be read.
        let e = engine(&[ROOT]);
        let mut referral = referral_to("example.org", &[("ns1.example.org", &[Z1])]).unwrap();
        referral.delegation.push((
            crate::inspector::testing::wire("example.org"),
            vec![5, b'a'],
        ));
        delegated_only(&e, Ok(referral));
        let err = e.discovery(&zone(), None).await.unwrap_err();
        assert!(detail(&err).contains("cannot be read"), "{err:?}");
        assert_eq!(cause(&err), DiscoveryFailure::Other);

        // Nine glue addresses of one name and family.
        let ips: Vec<String> = (1..=9).map(|i| format!("203.0.113.{i}")).collect();
        let nine: Vec<&str> = ips.iter().map(String::as_str).collect();
        let e = engine(&[ROOT]);
        delegated_only(
            &e,
            referral_to("example.org", &[("ns1.example.org", &nine)]),
        );
        let err = e.discovery(&zone(), None).await.unwrap_err();
        assert!(
            matches!(err, InspectorError::TooManyNameServers { count: 9, .. }),
            "{err:?}"
        );
        let e = engine(&[ROOT]);
        delegated_only(
            &e,
            referral_to("example.org", &[("ns1.example.org", &nine[..8])]),
        );
        assert_eq!(e.discovery(&zone(), None).await.unwrap().servers().len(), 8);

        // On the way down the same referral still shows the way: a server of the zone that
        // answers is found among the sixteen that were kept.
        let e = engine(&[ROOT]);
        delegated_only(&e, referral_to("example.org", &servers));
        for ip in &ips_of(16) {
            e.transport.reply(
                server(ip),
                "example.org",
                RecordType::NS,
                ns_set("example.org", &["ns0.example.org."]),
            );
            e.transport.reply(
                server(ip),
                "ns0.example.org",
                RecordType::A,
                address("ns0.example.org", RecordType::A, &["203.0.113.1"]),
            );
        }
        let found = e.discovery(&zone(), None).await.unwrap();
        assert!(!found.from_delegation());
        assert_eq!(found.servers().len(), 1);
    }

    fn ips_of(count: usize) -> Vec<String> {
        (1..=count).map(|i| format!("203.0.113.{i}")).collect()
    }

    /// The servers that name the zone of a name and then answer that it has no NS set
    /// contradict themselves: that is no statement that the name is not a delegated zone, and
    /// the failure is retryable. For `discover` of the same zone it is one.
    #[tokio::test(start_paused = true)]
    async fn servers_that_name_a_zone_and_deny_its_ns_set_are_not_a_zone_that_is_not_delegated() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        soa_path(&e, "www.example.org", &negative("example.org", true, true));
        for z in [Z1, Z2] {
            e.transport
                .reply(server(z), "example.org", RecordType::NS, nodata());
        }
        let err = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other, "{err:?}");
        assert!(err.is_retryable());
        assert!(
            detail(&err).contains("do not answer for it as a zone"),
            "{err:?}"
        );
        assert!(detail(&err).contains("NODATA"), "{err:?}");
        assert!(
            matches!(&err, InspectorError::NoNameServers { zone: at, .. } if *at == zone()),
            "{err:?}"
        );

        let err = e.discovery(&zone(), None).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::NotDelegated, "{err:?}");
    }

    // -----------------------------------------------------------------------------------------
    // What a root server answers with authority

    #[test]
    fn the_root_rule_takes_what_a_root_server_answers_with_authority() {
        use crate::inspector::testing::wire;
        let records = || Answer::records(crate::record::Ttl::from_secs(300).unwrap(), Vec::new());
        let cname = || Answer::Cname(TargetName::parse("example.net.").unwrap());
        let taken = |name: &str, answer: Answer, soa: &[&str]| {
            let soa: Vec<Vec<u8>> = soa.iter().map(|owner| wire(owner)).collect();
            from_a_root(&wire(name), &answer, &soa)
        };
        // The root zone's own names: the root and the top-level names, whatever the answer.
        assert!(taken(".", records(), &[]));
        assert!(taken(".", Answer::NoData, &["."]));
        assert!(taken("org", records(), &[]));
        assert!(taken("org", Answer::NoData, &["."]));
        assert!(taken("org", cname(), &[]));
        assert!(taken("nope", Answer::NxDomain, &["."]));
        // The zone of the root servers' own names, which they serve.
        assert!(taken(
            "a.root-servers.net",
            records(),
            &["root-servers.net"]
        ));
        assert!(taken(
            "root-servers.net",
            Answer::NoData,
            &["root-servers.net"]
        ));
        assert!(taken(
            "zz.root-servers.net",
            Answer::NxDomain,
            &["root-servers.net"]
        ));
        // NXDOMAIN with the root's SOA: the top-level domain does not exist.
        assert!(taken("www.nope", Answer::NxDomain, &["."]));
        assert!(taken("a.b.c.nope", Answer::NxDomain, &["."]));

        // Below a top-level domain anything else is not a root server's answer.
        for answer in [records(), cname(), Answer::NoData] {
            assert!(!taken("example.org", answer.clone(), &["."]), "{answer:?}");
            assert!(!taken("mail.example.org", answer, &["example.org"]));
        }
        assert!(!taken("example.org", Answer::NxDomain, &[]));
        assert!(!taken("example.org", Answer::NxDomain, &["example.org"]));
        assert!(!taken(
            "example.org",
            Answer::NxDomain,
            &[".", "example.org"]
        ));
        assert!(!taken(
            "8.8.8.in-addr.arpa",
            Answer::NoData,
            &["in-addr.arpa"]
        ));
        // A label boundary, not a suffix of octets.
        assert!(!taken("a.xroot-servers.net", records(), &[]));
        assert!(!taken("root-servers.net.example", records(), &[]));
    }

    /// A network that answers DNS at the root's address itself, from data of its own and with
    /// the AA flag (a local resolver serving local zones): whatever it says about a name below a
    /// top-level domain does not end the walk, and the discovery fails at the root.
    #[tokio::test(start_paused = true)]
    async fn an_authoritative_answer_from_the_root_about_a_deeper_name_is_not_a_root_servers() {
        let mut nxdomain_local = negative("example.org", false, true).unwrap();
        nxdomain_local
            .soa
            .push(crate::inspector::testing::wire("."));
        let local = [
            ns_set("example.org", &["ns1.example.org."]),
            ok(vec![rec(
                "example.org",
                RecordType::CNAME,
                300,
                "example.net.",
            )]),
            negative("example.org", true, true),
            nodata(),
            negative("example.org", false, true),
            nxdomain(),
            Ok(nxdomain_local),
        ];
        for answer in local {
            let mut remembering = config(&[ROOT]);
            remembering.root_unreachable_ttl = Duration::from_secs(60);
            let e = Engine::new(remembering, Fake::default()).unwrap();
            e.transport
                .reply(server(ROOT), "example.org", RecordType::NS, answer.clone());
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable, "{answer:?}");
            assert!(detail(&err).contains(NOT_FROM_A_ROOT), "{err:?}");
            assert!(detail(&err).contains("not a root server's"), "{err:?}");
            assert!(err.is_retryable());
            // Nothing else was asked, nothing is cached, and the failure is remembered.
            assert_eq!(e.transport.total_calls(), 1, "{answer:?}");
            assert_eq!(e.cache.len(), 0);
            assert!(e.remembered_root().is_some());

            // The zone of a name: the same.
            let e = engine(&[ROOT]);
            e.transport.reply(
                server(ROOT),
                "mail.example.org",
                RecordType::SOA,
                answer.clone(),
            );
            let err = e
                .discovery_of(&name("mail.example.org"), None)
                .await
                .unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable, "{answer:?}");
            assert_eq!(e.transport.total_calls(), 1, "{answer:?}");
        }

        // A root server among the hints that answers as one: the walk goes on to it.
        let e = engine(&[ROOT, "198.51.100.2"]);
        in_zone(&e);
        e.transport.reply(
            server("198.51.100.2"),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.org."]),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(servers.len(), 2);
        assert!(asked(&e).contains(&server(ROOT)));
    }

    /// What a root server does answer with authority still ends the walk: the data of a
    /// top-level name, and NXDOMAIN with the root's SOA for a name under a top-level domain that
    /// does not exist (the zone of the root servers' own names is held by
    /// `a_name_under_a_top_level_domain_that_does_not_exist_belongs_to_the_root_zone`).
    #[tokio::test(start_paused = true)]
    async fn what_a_root_server_answers_with_authority_ends_the_walk() {
        // A top-level zone the root's servers serve themselves.
        let e = engine(&[ROOT]);
        e.transport.reply(
            server(ROOT),
            "org",
            RecordType::NS,
            ns_set("org", &["a.nic.org."]),
        );
        root_refers_to_org(&e, "a.nic.org", RecordType::A);
        e.transport.reply(
            server(ORG),
            "a.nic.org",
            RecordType::A,
            address("a.nic.org", RecordType::A, &[ORG]),
        );
        let found = e.discovery(&name("org"), None).await.unwrap();
        assert_eq!(
            found.servers(),
            [NameServer::new(ns("a.nic.org."), server(ORG))]
        );
        assert!(!found.from_delegation());

        // A top-level domain that does not exist: the name is not a delegated zone.
        let e = engine(&[ROOT]);
        e.transport.reply(
            server(ROOT),
            "example.nope",
            RecordType::NS,
            negative(".", false, true),
        );
        let err = e.name_servers(&name("example.nope")).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::NotDelegated, "{err:?}");
    }

    /// A discovery that was under way when another one found the root unreachable, and then
    /// got an answer from a root server: the remembered failure is forgotten, and the next
    /// discovery asks the root again.
    #[tokio::test(start_paused = true)]
    async fn a_root_server_that_answers_ends_the_remembered_failure() {
        let mut remembering = config(&[ROOT]);
        remembering.root_unreachable_ttl = Duration::from_secs(60);
        let e = Engine::new(remembering, Fake::default()).unwrap();
        // The root does not answer for `example.com`, which fails that discovery after the
        // query timeout of three seconds, and answers every other question after one. The
        // discovery of `example.org` asks it a second time, for the address of a name server
        // without glue, after the servers of `org` (one and a half seconds): the answer comes
        // at three and a half, after the failure was noted.
        e.transport
            .on(server(ROOT), "example.com", RecordType::NS, Behavior::Hang);
        e.transport.slow(server(ROOT), Duration::from_secs(1));
        e.transport.slow(server(ORG), Duration::from_millis(1500));
        out_of_zone(&e);
        e.transport.reply(
            server("203.0.113.31"),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.net."]),
        );
        let (com, org) = (name("example.com"), zone());
        let started = Instant::now();
        let (failed, found) = tokio::join!(e.name_servers(&com), e.name_servers(&org));
        assert_eq!(
            cause(&failed.unwrap_err()),
            DiscoveryFailure::RootUnreachable
        );
        assert_eq!(found.unwrap().len(), 1);
        assert_eq!(started.elapsed(), Duration::from_millis(3500));
        assert_eq!(e.remembered_root(), None);
        // The next discovery asks the root again.
        let calls = e.transport.total_calls();
        let err = e.name_servers(&name("example.com")).await.unwrap_err();
        assert_eq!(remembered(&err), None);
        assert!(e.transport.total_calls() > calls);
        // Which it now remembers.
        assert!(e.remembered_root().is_some());
    }

    fn unlike_a_root(err: &InspectorError) -> bool {
        match err {
            InspectorError::NoNameServers {
                answered_unlike_a_root,
                ..
            } => *answered_unlike_a_root,
            other => panic!("expected NoNameServers, got {other:?}"),
        }
    }

    /// Design section 8.12: the error of a root that cannot be used says whether something
    /// answered at a root address unlike a root server, or whether nothing answered at all.
    #[tokio::test(start_paused = true)]
    async fn an_answer_unlike_a_root_servers_is_told_from_a_root_that_does_not_answer() {
        let roots = ["198.51.100.1", "198.51.100.2"];
        let unlike: Vec<(&str, Behavior)> = vec![
            // Authoritative data of its own about a name below a top-level domain.
            (
                "authoritative",
                Behavior::Seq(vec![ns_set("example.org", &["ns1.example.org."])]),
            ),
            // A resolver's answer: the records, without AA.
            (
                "recursive",
                Behavior::Seq(vec![Ok(reply(
                    0,
                    false,
                    vec![rec("example.org", RecordType::NS, 300, "ns1.example.org.")],
                ))]),
            ),
            (
                "refused",
                Behavior::Seq(vec![Ok(reply(5, false, Vec::new()))]),
            ),
            (
                "servfail",
                Behavior::Seq(vec![Ok(reply(2, false, Vec::new()))]),
            ),
            (
                "notimp",
                Behavior::Seq(vec![Ok(reply(4, false, Vec::new()))]),
            ),
        ];
        for (what, behavior) in unlike {
            // One root address answers so, the other stays silent: still told apart.
            let e = engine(&roots);
            e.transport.on(
                server(roots[0]),
                "example.org",
                RecordType::NS,
                behavior.clone(),
            );
            e.transport.on(
                server(roots[1]),
                "example.org",
                RecordType::NS,
                Behavior::Hang,
            );
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable, "{what}");
            assert!(unlike_a_root(&err), "{what}: {err:?}");
        }

        // Nothing answers: silence, or a network error, at every root address.
        for failure in [
            Behavior::Hang,
            Behavior::Seq(vec![Err(Failure::Network(
                "UDP receive failed: connection refused".to_owned(),
            ))]),
            Behavior::Seq(vec![Err(Failure::Unsendable(
                "UDP connect failed: network unreachable".to_owned(),
            ))]),
        ] {
            let e = engine(&roots);
            for root in roots {
                e.transport
                    .on(server(root), "example.org", RecordType::NS, failure.clone());
            }
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(
                cause(&err),
                DiscoveryFailure::RootUnreachable,
                "{failure:?}"
            );
            assert!(!unlike_a_root(&err), "{failure:?}: {err:?}");
        }

        // A failure below the root is another cause, and the flag is false with it, also when
        // the servers there answer something unusable.
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            Ok(reply(5, false, Vec::new())),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other);
        assert!(!unlike_a_root(&err));

        // The address of a name server looked up from the root: the same flag.
        let e = engine(&[ROOT]);
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns1.example.net", &["203.0.113.66"])]),
        );
        e.transport.reply(
            server(ROOT),
            "ns1.example.net",
            RecordType::A,
            Ok(reply(5, false, Vec::new())),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable, "{err:?}");
        assert!(unlike_a_root(&err), "{err:?}");
    }

    /// The remembered failure carries the flag of the discovery that found it, and the
    /// default (nothing remembered) is unchanged.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_root_failure_says_what_answered_at_the_root() {
        for (answered, outcome) in [
            (true, Behavior::Seq(vec![Ok(reply(5, false, Vec::new()))])),
            (false, Behavior::Hang),
        ] {
            let mut remembering = config(&[ROOT]);
            remembering.root_unreachable_ttl = Duration::from_secs(60);
            let e = Engine::new(remembering, Fake::default()).unwrap();
            e.transport
                .on(server(ROOT), "example.org", RecordType::NS, outcome);
            let err = e.name_servers(&zone()).await.unwrap_err();
            assert_eq!(remembered(&err), None);
            assert_eq!(unlike_a_root(&err), answered);
            let calls = e.transport.total_calls();
            let err = e.name_servers(&name("example.com")).await.unwrap_err();
            assert!(remembered(&err).is_some());
            assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable);
            assert_eq!(unlike_a_root(&err), answered, "{err:?}");
            assert_eq!(e.transport.total_calls(), calls);
        }
    }
}
