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
//! The cuts below the top-level domains are also remembered by the inspector for later
//! discoveries ([`CutMemory`]), for at most 30 s, but only a cut reached through glue alone:
//! from a server of its top-level domain down, every server was asked at an address the
//! referral of its own cut gave as glue, none at an address that was looked up and none at a
//! root hint address. The cut keeps the address of the top-level server its chain began at,
//! and a walk takes it only after this discovery's own root referral for that top-level domain
//! gives that address as glue: every discovery asks the root, and every top-level domain it
//! uses comes from its own root answer. A discovery in which something answered at a root
//! address unlike a root server leaves nothing in the memory and takes nothing from it.
//!
//! A name server address lookup that would nest deeper than [`MAX_GLUELESS_DEPTH`] is put off,
//! not given up: when the outermost walk then finds no server of a cut to ask, it looks up the
//! names put off from its own level, the deepest first, and tries the servers that waited for
//! them again, for as long as a round establishes a new address. An address lookup that failed
//! for reasons of its servers is not made again in the discovery. So a remembered cut that
//! spares a lookup a level of nesting does not change what a discovery finds, and silent
//! servers cost their timeout once.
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
use super::cuts::{CutMemory, Delegation, LeftOut, Lifetime};
use super::discovery::{
    MAX_ADDRESSES_PER_NAME, MAX_NS_NAMES, MAX_ZONE_CLIMB, NsCache, RootObservation, ZoneHint,
    owner_name, refusal, soa_zone,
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
    /// When the oldest thing this cut rests on arrived: its own referral, one on the way to
    /// the server that gave it, or what the address of that server was found through. `None`
    /// for the root hints, which are configuration.
    basis: Option<Instant>,
    /// For a cut taken from the memory of the inspector, which stored referral it is.
    remembered: Option<u64>,
    /// The address of the server of the top-level domain at which the chain of referrals that
    /// produced this cut began, when that chain consists of glue alone: every server on it was
    /// asked at an address the referral of its own cut gave as glue, none at an address the
    /// walk looked up and none at a root hint address (design section 8.12, "Which remembered
    /// cut is trusted"). `None` for the root, the top-level domains, a cut of several labels
    /// that a root referral named, and every cut whose chain is not glue alone: those are not
    /// remembered.
    source: Option<IpAddr>,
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
    /// A referral to this cut, and the smallest TTL of its records.
    Referral(Vec<u8>, Cut, u32),
    /// Nothing to go on: the kind of the answer, for the error, and whether a DNS message
    /// arrived (as opposed to a timeout or a network error).
    Nothing(&'static str, bool),
}

/// Why a walk gave no authoritative answer.
#[derive(Clone, Debug)]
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
    /// A root server has given a referral or an answer the walk takes: from now on the
    /// remembered cuts may be used.
    rooted: bool,
    /// When the oldest referral of the remembered cuts this discovery used arrived. `None`
    /// while it has used none.
    basis: Option<Instant>,
    /// Something answered at a root address with a message a root server does not send: this
    /// discovery takes nothing from the memory and leaves nothing in it.
    tainted: bool,
    /// What to publish once the discovery finishes.
    updates: &'a mut DiscoveryUpdates,
    /// Name servers whose address lookup the nesting limit put off in the current outermost
    /// walk, not yet looked up from its level.
    deferred: Vec<TargetName>,
    /// How many lookups the nesting limit has put off so far.
    cutoffs: usize,
    /// How many lookups the guard against a lookup inside itself has stopped so far.
    guarded: usize,
    /// Address lookups that failed for reasons of the servers, not of the context (no lookup
    /// in them was put off or stopped by the guard, and the deadline had not passed): not
    /// made again in this discovery.
    failed: HashMap<(Vec<u8>, u16), Failed>,
    /// Remembered cuts none of whose servers helped a walk, which went to the parent to learn
    /// the delegation again: the cut, the question, the delegation as remembered, and the
    /// failure. When the parent gives the same delegation, the walk fails as it did, without
    /// asking those servers a second time.
    relearning: Vec<(Vec<u8>, Ask, Fingerprint, Failed)>,
    /// The top-level domains this discovery's root referrals gave, in wire form.
    from_root: Vec<Vec<u8>>,
    /// The addresses of the root hints this discovery was created with.
    hints: Vec<IpAddr>,
}

/// What a discovery learned about the root and cuts. Shared caches see it once discovery finishes.
#[derive(Default)]
pub(super) struct DiscoveryUpdates {
    cuts: Vec<LearnedCut>,
    root_answered: Option<Instant>,
    root_failed: Option<RootObservation>,
}

struct LearnedCut {
    zone: Vec<u8>,
    delegation: Delegation,
    source: IpAddr,
    lifetime: Lifetime,
    generation: u64,
    #[cfg(test)]
    from: Vec<u8>,
}

impl DiscoveryUpdates {
    /// Applies observations after a finished discovery. Interrupted discovery leaves no entries.
    pub(super) fn publish<R>(self, cache: &NsCache, result: &Result<R, InspectorError>) {
        if matches!(
            result,
            Err(InspectorError::Stopped { .. }
                | InspectorError::NoNameServers {
                    cause: DiscoveryFailure::TimedOut,
                    ..
                })
        ) {
            return;
        }
        if let Some(at) = self.root_answered {
            cache.note_root(RootObservation { at, failure: None });
        }
        if matches!(
            result,
            Err(InspectorError::NoNameServers {
                cause: DiscoveryFailure::RootUnreachable,
                ..
            })
        ) && let Some(root) = self.root_failed
        {
            cache.note_root(root);
        }
        for cut in self.cuts {
            let stored = cache.cuts.remember_if_current(
                &cut.zone,
                cut.delegation,
                cut.source,
                cut.lifetime,
                cut.generation,
            );
            #[cfg(test)]
            if stored.is_some() {
                cache.cuts.note_stored(&cut.zone, &cut.from);
            }
            #[cfg(not(test))]
            let _ = stored;
        }
    }
}

/// A delegation in a fixed order, to tell whether a parent gave the same one again.
#[derive(Debug, PartialEq, Eq)]
struct Fingerprint {
    names: Vec<Vec<u8>>,
    glue: Vec<(Vec<u8>, IpAddr)>,
}

impl Fingerprint {
    fn of(cut: &Cut) -> Fingerprint {
        let mut names: Vec<Vec<u8>> = cut.names.iter().map(|name| name.wire().to_vec()).collect();
        names.sort();
        names.dedup();
        let mut glue = cut.glue.clone();
        glue.sort();
        glue.dedup();
        Fingerprint { names, glue }
    }
}

impl<'a, T: Transport> Descent<'a, T> {
    /// A discovery that starts at `roots`, of which the addresses of the configured families
    /// are asked. The roots are the application's choice: no address policy applies to them.
    pub(super) fn new(
        engine: &'a Engine<T>,
        roots: &[SocketAddr],
        until: Until,
        updates: &'a mut DiscoveryUpdates,
    ) -> Self {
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
                basis: None,
                remembered: None,
                source: None,
            },
        );
        Descent {
            engine,
            until,
            budget: MAX_DESCENT_QUESTIONS,
            cuts,
            known: HashMap::new(),
            resolving: Vec::new(),
            rooted: false,
            basis: None,
            tainted: false,
            updates,
            deferred: Vec::new(),
            cutoffs: 0,
            guarded: 0,
            failed: HashMap::new(),
            relearning: Vec::new(),
            from_root: Vec::new(),
            hints: roots.iter().map(SocketAddr::ip).collect(),
        }
    }

    /// When the oldest referral of the remembered cuts this discovery used arrived; `None`
    /// when it used none. A list built by the discovery is no younger than that, and neither
    /// is a cut it learns from a server whose address it looked up (design section 8.12,
    /// "Delegations remembered between discoveries").
    pub(crate) fn basis(&self) -> Option<Instant> {
        self.basis
    }

    /// The NS names of `zone` and the addresses of each in the configured families: steps 1
    /// to 3 of design section 8.12. An NS name with no address in those families has an empty
    /// list; an address that could not be established is an error, never a shorter list.
    ///
    /// The flag is true when the names are the zone's own NS set, given with authority, and
    /// false when they are the delegation's because no server of the zone gave that answer.
    /// Such a list describes a zone that does not answer at the moment: it is returned, and it
    /// is not kept in the cache.
    ///
    /// The instant is that of [`Descent::basis`].
    pub(crate) async fn run(
        mut self,
        zone: &DomainName,
    ) -> Result<(Vec<(TargetName, Vec<IpAddr>)>, bool, Option<Instant>), InspectorError> {
        let (found, cacheable) = self.servers_of_zone(zone, None).await?;
        Ok((found, cacheable, self.basis))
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

    /// True once the deadline of the call has passed, or the stop the call runs under has
    /// fired (design section 8.15). Questions are then no longer sent, so a walk that fails
    /// says nothing about the servers it did not ask, and remembers nothing of them.
    fn expired(&self) -> bool {
        self.until.is_some_and(|at| at <= Instant::now()) || crate::stop::fired()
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
        if let Some(failed) = self.failed.get(&key) {
            return Err(failed.clone());
        }
        let context = (self.cutoffs, self.guarded);
        let found = self.look_up(name, rtype, depth).await;
        match found {
            Ok(ips) => {
                self.known.insert(key, ips.clone());
                Ok(ips)
            }
            Err(failed) => {
                if !failed.exhausted && context == (self.cutoffs, self.guarded) && !self.expired() {
                    self.failed.insert(key, failed.clone());
                }
                Err(failed)
            }
        }
    }

    /// [`Descent::addresses`] without what this discovery already knows.
    async fn look_up(
        &mut self,
        name: &[u8],
        rtype: u16,
        depth: usize,
    ) -> Result<Vec<IpAddr>, Failed> {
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
        Ok(ips)
    }

    /// The addresses to ask a name server at that a referral named without usable glue: its
    /// addresses in the configured families that the address policy accepts. Empty when they
    /// cannot be established, when the nesting limit is reached, or when the lookup of this
    /// very name is already under way further out; the caller then goes on to the next server.
    /// Addresses this discovery has already established are taken at any depth. A lookup the
    /// nesting limit stops is put off ([`Descent::deferred`]) for the outermost walk.
    ///
    /// Boxed: the walk for the address may meet another server without glue.
    fn glueless<'s>(
        &'s mut self,
        name: TargetName,
        depth: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, Failed>> + Send + 's>> {
        Box::pin(async move {
            let wire = name.wire().to_vec();
            let allow_private = self.engine.config.allow_private_addresses;
            let usable = |ips: &[IpAddr]| -> Vec<SocketAddr> {
                ips.iter()
                    .take(MAX_ADDRESSES_PER_NAME)
                    .filter(|ip| refusal(**ip, allow_private).is_none())
                    .map(|ip| SocketAddr::new(*ip, DNS_PORT))
                    .collect()
            };
            let types = self.types();
            if types
                .iter()
                .all(|rtype| self.known.contains_key(&(wire.clone(), *rtype)))
            {
                let mut servers = Vec::new();
                for rtype in &types {
                    if let Some(ips) = self.known.get(&(wire.clone(), *rtype)) {
                        servers.extend(usable(ips));
                    }
                }
                return Ok(servers);
            }
            if self.resolving.contains(&wire) {
                self.guarded += 1;
                return Ok(Vec::new());
            }
            if depth >= MAX_GLUELESS_DEPTH {
                self.cutoffs += 1;
                if !self.deferred.iter().any(|put_off| put_off.wire() == wire) {
                    self.deferred.push(name);
                }
                return Ok(Vec::new());
            }
            self.resolving.push(wire.clone());
            let mut servers = Vec::new();
            let mut exhausted = None;
            for rtype in self.types() {
                match self.addresses(&wire, rtype, depth + 1).await {
                    Ok(ips) => servers.extend(usable(&ips)),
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
        if depth == 0 {
            // What an earlier outermost walk put off belongs to that walk.
            self.deferred.clear();
        }
        let mut cut = self.start_of(name);
        // Every round follows a referral to a cut strictly below `cut` and at or above `name`,
        // so there are at most as many rounds as the name has labels, and a cut the walk went
        // back from to its parent is not gone back from again.
        loop {
            let mut hops = match self.cuts.get(&cut) {
                Some(known) => rotated(&known.hops),
                None => Vec::new(),
            };
            let mut outcomes: Vec<&'static str> = Vec::new();
            let mut referred: Option<Vec<u8>> = None;
            let mut silent = 0usize;
            // A server of the cut answered with a message the walk could not take.
            let mut answered = false;
            // A question went to a server of the cut.
            let mut asked = false;
            // Servers of the cut wait for a lookup the nesting limit put off.
            let mut blocked;
            let mut rounds = 0usize;
            loop {
                // The servers without glue whose lookup the nesting limit put off.
                let mut waiting: Vec<Hop> = Vec::new();
                'hops: for hop in hops {
                    let cutoffs = self.cutoffs;
                    let (servers, looked_up) = match &hop {
                        Hop::Addr(server) => (vec![*server], false),
                        Hop::Name(server) => {
                            let guarded = self.guarded;
                            let found = self.glueless(server.clone(), depth).await?;
                            // A lookup that ended for reasons of its servers (no address, or a
                            // failure), not of this discovery's context, tried the server.
                            if found.is_empty()
                                && self.guarded == guarded
                                && self.cutoffs == cutoffs
                            {
                                asked = true;
                            }
                            (found, true)
                        }
                    };
                    if servers.is_empty() && self.cutoffs > cutoffs {
                        waiting.push(hop);
                        continue;
                    }
                    for server in servers {
                        let step = self.step(server, &ask, &cut).await?;
                        asked = true;
                        if cut == ROOT {
                            match &step {
                                // A root server answered: whatever was noted about the root is
                                // past, and the network answers at the root's addresses as a
                                // root server.
                                Step::Found(..) | Step::Referral(..) => {
                                    self.updates.root_answered = Some(Instant::now());
                                    self.rooted = true;
                                }
                                Step::Nothing(_, true) => self.taint(),
                                Step::Nothing(_, false) => {}
                            }
                        }
                        match step {
                            Step::Found(found, soa) => return Ok(Walked { found, soa, cut }),
                            Step::Referral(below, servers, ttl) => {
                                self.learn(
                                    &cut,
                                    below.clone(),
                                    servers,
                                    ttl,
                                    (!looked_up).then(|| server.ip()),
                                );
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
                blocked = !waiting.is_empty();
                // At the outermost level, look up what was put off and try the servers that
                // waited for it again, as long as a round establishes a new address. Each such
                // round costs a question, so the question limit bounds them, and the count
                // bounds them even without it.
                if referred.is_some()
                    || depth > 0
                    || !blocked
                    || self.expired()
                    || rounds >= MAX_DESCENT_QUESTIONS
                {
                    break;
                }
                rounds += 1;
                if !self.settle().await? {
                    break;
                }
                hops = waiting;
            }
            match referred {
                // The referral's cut, or a remembered one below it that holds the name.
                Some(_) => {
                    cut = self.start_of(name);
                    if let Some(failed) = self.failed_again(&cut, &ask) {
                        return Err(failed);
                    }
                }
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
                        self.updates.root_failed = Some(RootObservation {
                            at: Instant::now(),
                            failure: Some((detail.clone(), unlike_a_root)),
                        });
                    }
                    let failed = Failed {
                        cause: if at_root {
                            DiscoveryFailure::RootUnreachable
                        } else {
                            DiscoveryFailure::Other
                        },
                        detail,
                        unlike_a_root,
                        exhausted: false,
                    };
                    // A remembered cut whose servers were asked and gave nothing usable
                    // (silence over full timeouts included) is not used again, and the walk
                    // learns the delegation anew from the parent. Not when the cause can be
                    // this call's context: no server could be asked (the address policy, the
                    // address families), servers waited for a lookup the nesting limit put
                    // off, or the deadline of the call ended the walk.
                    if asked
                        && !blocked
                        && !self.expired()
                        && let Some(known) = self.cuts.get(&cut)
                        && let Some(id) = known.remembered
                    {
                        self.engine.cache.cuts.forget(&cut, id);
                        if !self.relearning.iter().any(|(zone, ..)| *zone == cut) {
                            let delegation = Fingerprint::of(known);
                            self.relearning
                                .push((cut.clone(), ask.clone(), delegation, failed));
                            self.cuts.remove(&cut);
                            cut = self.start_of(name);
                            continue;
                        }
                    }
                    // A walk that went back to the parent of a remembered cut and got no
                    // delegation from it fails as it did at that cut: the parent was asked only
                    // to learn the delegation anew.
                    if let Some((.., earlier)) = self.relearning.iter().find(|(zone, asked, ..)| {
                        zone.as_slice() != cut.as_slice()
                            && is_within(zone, &cut)
                            && asked.name == ask.name
                            && asked.rtype == ask.rtype
                    }) {
                        return Err(earlier.clone());
                    }
                    return Err(failed);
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
                    Some((below, servers)) => Step::Referral(
                        below,
                        servers,
                        reply.as_ref().map_or(0, |reply| reply.referral_ttl),
                    ),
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

    /// Looks up, from the outermost level, the names the nesting limit put off, and what their
    /// own lookups put off in turn, the deepest first. True when an address was established.
    ///
    /// A name is taken up again only after a name it waits for that had not come up before:
    /// the names are finitely many, and each lookup is bounded by the question limit.
    async fn settle(&mut self) -> Result<bool, Failed> {
        let before = self.known.len();
        let mut stack: Vec<TargetName> = std::mem::take(&mut self.deferred);
        let mut seen: Vec<Vec<u8>> = stack.iter().map(|name| name.wire().to_vec()).collect();
        while let Some(name) = stack.pop() {
            self.glueless(name.clone(), 0).await?;
            if self.knows(name.wire()) {
                continue;
            }
            let waits_for: Vec<TargetName> = std::mem::take(&mut self.deferred)
                .into_iter()
                .filter(|deeper| !seen.iter().any(|wire| wire == deeper.wire()))
                .collect();
            if waits_for.is_empty() {
                continue;
            }
            stack.push(name);
            for deeper in waits_for {
                seen.push(deeper.wire().to_vec());
                stack.push(deeper);
            }
        }
        self.deferred.clear();
        Ok(self.known.len() > before)
    }

    /// Whether the addresses of `name` in every configured family are established.
    fn knows(&self, name: &[u8]) -> bool {
        self.types()
            .iter()
            .all(|rtype| self.known.contains_key(&(name.to_vec(), *rtype)))
    }

    /// The failure a walk asking `ask` had at the remembered cut `cut`, when the parent has now
    /// given the same delegation for it: the same servers would be asked the same question.
    fn failed_again(&self, cut: &[u8], ask: &Ask) -> Option<Failed> {
        let known = self.cuts.get(cut)?;
        let (_, _, delegation, failed) = self.relearning.iter().find(|(zone, asked, ..)| {
            zone.as_slice() == cut && asked.name == ask.name && asked.rtype == ask.rtype
        })?;
        (*delegation == Fingerprint::of(known)).then(|| failed.clone())
    }

    /// Where a walk for `name` starts: the deepest cut known for it, after a remembered cut
    /// deeper than every cut seen in this discovery has been taken from the memory of the
    /// inspector. Not before a root server has answered this discovery, and not with
    /// `ns_cache_ttl` zero.
    ///
    /// A remembered cut gets its servers from its NS names and glue here, with the address
    /// policy and the address families of now, and makes the discovery as old as its basis.
    fn start_of(&mut self, name: &[u8]) -> Vec<u8> {
        let seen = self.deepest_cut(name);
        if !self.rooted || self.tainted || self.engine.config.ns_cache_ttl.is_zero() {
            return seen;
        }
        // Only below a top-level domain whose delegation this discovery's root gave, and only
        // a cut whose source is glue of that referral.
        let Some(glue) = top_level(name)
            .and_then(|tld| self.cuts.get(tld))
            .map(|known| {
                known
                    .glue
                    .iter()
                    .map(|(_, ip)| *ip)
                    .collect::<Vec<IpAddr>>()
            })
        else {
            return seen;
        };
        let Some((zone, remembered)) = self.memory().recall(name, seen.len(), &glue) else {
            return seen;
        };
        self.adopt(seen, zone, remembered)
    }

    /// Takes the remembered cut `zone` into this discovery, unless this discovery went back
    /// from it to its parent: then `seen`, where the walk would start without it.
    fn adopt(
        &mut self,
        seen: Vec<u8>,
        zone: Vec<u8>,
        remembered: super::cuts::Remembered,
    ) -> Vec<u8> {
        // A cut this discovery went back from is learned from its parent, not taken again.
        if self.relearning.iter().any(|(gone, ..)| *gone == zone) {
            return seen;
        }
        let config = &self.engine.config;
        let Delegation {
            names,
            glue,
            left_out,
        } = remembered.delegation;
        let hops = hops_of(
            &names,
            &glue,
            config.ip_families,
            config.allow_private_addresses,
        );
        self.basis = Some(
            self.basis
                .map_or(remembered.basis, |basis| basis.min(remembered.basis)),
        );
        self.cuts.insert(
            zone.clone(),
            Cut {
                hops,
                names,
                glue,
                left_out,
                basis: Some(remembered.basis),
                remembered: Some(remembered.id),
                source: Some(remembered.source),
            },
        );
        zone
    }

    /// Takes in the cut `below` that a server of `cut` referred the walk to, and remembers it
    /// when it may be (design section 8.12, "Which remembered cut is trusted"). `at`: the
    /// address that server was asked at when it was glue of `cut`; `None` when the walk looked
    /// it up, so the cut is also no younger than the oldest remembered cut of this discovery.
    fn learn(
        &mut self,
        cut: &[u8],
        below: Vec<u8>,
        mut servers: Cut,
        ttl: u32,
        at: Option<IpAddr>,
    ) {
        let now = Instant::now();
        let from = self.cuts.get(cut);
        let mut basis = from
            .and_then(|known| known.basis)
            .map_or(now, |parent| parent.min(now));
        if at.is_none()
            && let Some(used) = self.basis
        {
            basis = basis.min(used);
        }
        servers.basis = Some(basis);
        // The source: none when the root referred (a top-level domain, or a cut of several
        // labels that real root servers do not send); none when the server was looked up or
        // asked at a root hint address; the server's address when it is a server of a
        // top-level domain; the parent's otherwise, none staying none.
        let at = at.filter(|ip| !self.hints.contains(ip));
        servers.source = if cut == ROOT {
            if parent(&below) == Some(ROOT) {
                self.from_root.push(below.clone());
            }
            None
        } else if at.is_none() {
            None
        } else if parent(cut) == Some(ROOT) {
            at
        } else {
            from.and_then(|known| known.source)
        };
        // A top-level domain is never remembered: every discovery has it from its own root.
        if cut != ROOT {
            self.remember(&below, cut, &servers, now, basis, ttl);
        }
        self.cuts.insert(below, servers);
    }

    /// Something answered at a root address unlike a root server: what this discovery stored
    /// in the memory is taken out again, and it stores and takes nothing more.
    fn taint(&mut self) {
        if self.tainted {
            return;
        }
        self.tainted = true;
        self.updates.cuts.clear();
        // And what any discovery stored under a top-level domain this one had from the root.
        for tld in &self.from_root {
            self.engine.cache.cuts.forget_under(tld);
        }
    }

    /// The memory of the inspector.
    fn memory(&self) -> &CutMemory {
        &self.engine.cache.cuts
    }

    /// Remembers the cut `zone`, learned now from a referral by a server of `from` whose
    /// records' smallest TTL is `ttl`, for no longer than `ns_cache_ttl`; nothing with
    /// `ns_cache_ttl` zero, in a discovery that is tainted, or for a cut without a source.
    fn remember(
        &mut self,
        zone: &[u8],
        from: &[u8],
        cut: &Cut,
        learned: Instant,
        basis: Instant,
        ttl: u32,
    ) {
        let limit = self.engine.config.ns_cache_ttl;
        if limit.is_zero() || self.tainted {
            return;
        }
        let Some(source) = cut.source else {
            return;
        };
        #[cfg(not(test))]
        let _ = from;
        let delegation = Delegation {
            names: cut.names.clone(),
            glue: cut.glue.clone(),
            left_out: cut.left_out,
        };
        let generation = self.memory().generation();
        self.updates.cuts.push(LearnedCut {
            zone: zone.to_vec(),
            delegation,
            source,
            lifetime: Lifetime {
                learned,
                basis,
                ttl,
                limit,
            },
            generation,
            #[cfg(test)]
            from: from.to_vec(),
        });
    }

    /// The deepest cut seen in this discovery that `name` is at or below; the root when no
    /// other is.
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
    let mut glue: Vec<(Vec<u8>, IpAddr)> = Vec::new();
    for name in &names {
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
            }
        }
    }
    Some((
        below.to_vec(),
        Cut {
            hops: hops_of(&names, &glue, families, allow_private),
            names,
            glue,
            left_out,
            basis: None,
            remembered: None,
            source: None,
        },
    ))
}

/// The servers to ask of a cut with these NS names and this glue: each address of the
/// configured families that the address policy accepts, once, then each name left without one
/// of those. The same for a cut just read from a referral and for a remembered one, so the
/// policy and the families in force when a cut is used are the ones that apply.
fn hops_of(
    names: &[TargetName],
    glue: &[(Vec<u8>, IpAddr)],
    families: IpFamilies,
    allow_private: bool,
) -> Vec<Hop> {
    let mut addresses: Vec<Hop> = Vec::new();
    let mut glueless: Vec<Hop> = Vec::new();
    let mut seen: Vec<IpAddr> = Vec::new();
    for name in names {
        let mut usable = 0usize;
        for (owner, ip) in glue {
            if owner.as_slice() != name.wire()
                || !wanted(families, *ip)
                || refusal(*ip, allow_private).is_some()
            {
                continue;
            }
            usable += 1;
            if !seen.contains(ip) {
                seen.push(*ip);
                addresses.push(Hop::Addr(SocketAddr::new(*ip, DNS_PORT)));
            }
        }
        if usable == 0 {
            glueless.push(Hop::Name(name.clone()));
        }
    }
    addresses.extend(glueless);
    addresses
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

/// The top-level domain `name` is at or below, in wire form; `None` for the root and for a
/// name cut short.
fn top_level(name: &[u8]) -> Option<&[u8]> {
    let mut current = name;
    loop {
        let above = parent(current)?;
        if above == ROOT {
            return Some(current);
        }
        current = above;
    }
}

/// The wire name one label up; `None` for the root and for a name cut short.
pub(crate) fn parent(name: &[u8]) -> Option<&[u8]> {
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

    #[tokio::test(start_paused = true)]
    async fn interrupted_discovery_does_not_publish_partial_referrals() {
        use crate::inspector::within::Guard;
        use std::future::Future;
        use std::task::{Context, Waker};

        for enclosing in [false, true] {
            let (asked, rtype) = if enclosing {
                ("www.example.org", RecordType::SOA)
            } else {
                ("example.org", RecordType::NS)
            };
            for (stopped, view_deadline) in [(true, false), (false, true), (false, false)] {
                let budget = Duration::from_secs(1);
                let mut config = config(&[ROOT]);
                if !stopped && !view_deadline {
                    config.discovery_timeout = budget;
                }
                let e = Engine::new(config, Fake::default()).unwrap();
                in_zone(&e);
                if enclosing {
                    soa_path(&e, asked, &ok(vec![soa("example.org")]));
                }
                for z in [Z1, Z2] {
                    e.transport.on(server(z), asked, rtype, Behavior::Hang);
                }
                let signal = crate::StopSignal::new();
                let stops = [signal.clone()];
                let guard = Guard {
                    engine: &e,
                    until: view_deadline.then(|| Instant::now() + budget),
                    stops: &stops,
                };
                let name = name(asked);
                let mut discovering = std::pin::pin!(async {
                    if enclosing {
                        guard.discover_zone_of(&name).await
                    } else {
                        guard.discover(&name).await
                    }
                });
                assert!(
                    discovering
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                assert!(asked_at(&e, Z1) + asked_at(&e, Z2) > 0);
                assert!(!e.cache.cuts.holds("example.org"));
                if stopped {
                    signal.stop();
                }
                let error = discovering.await.unwrap_err();
                if stopped {
                    assert!(matches!(error, InspectorError::Stopped { .. }), "{error:?}");
                } else {
                    assert_eq!(cause(&error), DiscoveryFailure::TimedOut);
                }
                assert_eq!(e.cache.len(), 0);
                assert!(!e.cache.cuts.holds("example.org"));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stopped_discovery_does_not_remember_a_glueless_lookup_failure_at_the_root() {
        use crate::inspector::within::Guard;
        use std::future::Future;
        use std::task::{Context, Waker};

        let mut remembering = config(&[ROOT]);
        remembering.root_unreachable_ttl = Duration::from_secs(60);
        let e = Engine::new(remembering, Fake::default()).unwrap();
        root_refers_to_org(&e, "example.org", RecordType::NS);
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to(
                "example.org",
                &[("first.example.net", &[]), ("second.example.net", &[])],
            ),
        );
        e.transport.reply(
            server(ROOT),
            "first.example.net",
            RecordType::A,
            Err(Failure::Timeout),
        );
        e.transport.on(
            server(ROOT),
            "second.example.net",
            RecordType::A,
            Behavior::Hang,
        );
        let signal = crate::StopSignal::new();
        let stops = [signal.clone()];
        let guard = Guard {
            engine: &e,
            until: None,
            stops: &stops,
        };
        let zone = zone();
        let mut discovering = std::pin::pin!(guard.discover(&zone));
        assert!(
            discovering
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(asked_about(&e, ROOT, "first.example.net", RecordType::A), 1);
        assert_eq!(
            asked_about(&e, ROOT, "second.example.net", RecordType::A),
            1
        );
        assert_eq!(e.remembered_root(), None);
        signal.stop();
        assert!(matches!(
            discovering.await,
            Err(InspectorError::Stopped { .. })
        ));
        assert_eq!(e.remembered_root(), None);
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
        let mut updates = DiscoveryUpdates::default();
        let mut descent = Descent::new(&e, &[server(ROOT)], None, &mut updates);
        descent.budget = 3;
        let err = descent.run(&zone()).await.unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::Other);
        assert!(detail(&err).contains("more than 160 questions"), "{err:?}");
        assert_eq!(e.transport.total_calls(), 3);
        // With exactly the five it needs, it succeeds.
        let e = engine(&[ROOT]);
        in_zone(&e);
        let mut updates = DiscoveryUpdates::default();
        let mut descent = Descent::new(&e, &[server(ROOT)], None, &mut updates);
        descent.budget = 5;
        let (found, authoritative, _) = descent.run(&zone()).await.unwrap();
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

    // -----------------------------------------------------------------------------------------
    // Delegations remembered between discoveries

    /// An engine whose cut memory keeps nothing: discovery from the root as before it existed,
    /// the list cache unchanged.
    fn forgetful(config: InspectorConfig) -> Engine<Fake> {
        let mut e = Engine::new(config, Fake::default()).unwrap();
        e.cache.cuts = CutMemory::with_limit(0);
        e
    }

    /// How many questions about `name` and `rtype` went to `to`.
    fn asked_about(e: &Engine<Fake>, to: &str, name: &str, rtype: RecordType) -> usize {
        let wire = crate::inspector::testing::wire(name);
        let code = rtype.code().unwrap();
        e.transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, ask)| *at == server(to) && ask.name == wire && ask.rtype == code)
            .count()
    }

    /// The address of `a.nic.org` as [`root_refers_to_org`] delegates `org`.
    fn org_source() -> IpAddr {
        ORG.parse().unwrap()
    }

    /// How many questions went to `to`.
    fn asked_at(e: &Engine<Fake>, to: &str) -> usize {
        e.transport
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(at, _)| *at == server(to))
            .count()
    }

    /// `n0.example.org` to `n19.example.org`, names that do not exist in `example.org`.
    fn twenty(e: &Engine<Fake>) -> Vec<DomainName> {
        in_zone(e);
        (0..20)
            .map(|i| {
                let asked = format!("n{i}.example.org");
                soa_path(e, &asked, &negative("example.org", false, true));
                name(&asked)
            })
            .collect()
    }

    /// The question count the memory exists for: twenty names of one zone, one after another.
    /// The first costs what it costs without the memory; every later one asks the root (the
    /// first question of every discovery goes there) and the zone, and not the servers of `org`.
    #[tokio::test(start_paused = true)]
    async fn twenty_names_of_one_zone_ask_the_servers_of_the_top_level_domain_once() {
        let cold = forgetful(config(&[ROOT]));
        let names = twenty(&cold);
        let mut without = Vec::new();
        for (i, asked) in names.iter().enumerate() {
            without.push(cold.discovery_of(asked, None).await.unwrap());
            if i == 0 {
                assert_eq!(cold.transport.total_calls(), 6);
            }
        }
        assert_eq!(cold.transport.total_calls(), 6 + 19 * 3);
        assert_eq!(asked_at(&cold, ROOT), 20);
        assert_eq!(asked_at(&cold, ORG), 20);

        let warm = engine(&[ROOT]);
        twenty(&warm);
        let mut with = Vec::new();
        for (i, asked) in names.iter().enumerate() {
            with.push(warm.discovery_of(asked, None).await.unwrap());
            if i == 0 {
                assert_eq!(warm.transport.total_calls(), 6, "the first name as before");
            }
        }
        assert_eq!(with, without);
        assert_eq!(warm.transport.total_calls(), 6 + 19 * 2);
        assert_eq!(asked_at(&warm, ROOT), 20);
        assert_eq!(asked_at(&warm, ORG), 1);
        // What is remembered: `example.org` from the servers of `org`. Not `org`, which every
        // discovery has from its own root answer.
        assert!(!warm.cache.cuts.holds("org"));
        assert!(warm.cache.cuts.holds("example.org"));
        assert_eq!(warm.cache.cuts.len(), 1);
    }

    /// The memory changes the questions and never the result: the same scenarios, run on an
    /// engine without it and run twice on one with it, the list cache emptied in between, so
    /// that the second run starts from the remembered cuts.
    #[tokio::test(start_paused = true)]
    async fn remembered_cuts_change_no_result() {
        type Setup = fn(&Engine<Fake>);
        let scenarios: Vec<(&str, Setup, Option<&str>)> = vec![
            ("in the zone", in_zone, None),
            (
                "without glue",
                |e| {
                    out_of_zone(e);
                    e.transport.reply(
                        server("203.0.113.31"),
                        "example.org",
                        RecordType::NS,
                        ns_set("example.org", &["ns1.example.net."]),
                    );
                },
                None,
            ),
            (
                "name in the zone",
                |e| {
                    in_zone(e);
                    soa_path(e, "www.example.org", &negative("example.org", true, true));
                },
                Some("www.example.org"),
            ),
            ("child zone", sub_zone, Some("x.sub.example.org")),
            (
                "silent servers",
                |e| {
                    delegated_only(
                        e,
                        referral_to(
                            "example.org",
                            &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                        ),
                    );
                },
                None,
            ),
            (
                "refused glue",
                |e| {
                    delegated_only(
                        e,
                        referral_to(
                            "example.org",
                            &[("ns1.example.org", &["10.0.0.1", "127.0.0.1"])],
                        ),
                    );
                },
                None,
            ),
            (
                "refusing servers, name",
                |e| {
                    soa_path(e, "www.example.org", &Ok(reply(5, false, Vec::new())));
                },
                Some("www.example.org"),
            ),
            (
                "not delegated",
                |e| {
                    root_refers_to_org(e, "example.org", RecordType::NS);
                    e.transport
                        .reply(server(ORG), "example.org", RecordType::NS, nxdomain());
                },
                None,
            ),
            (
                "no address",
                |e| {
                    out_of_zone(e);
                    e.transport.reply(
                        server("203.0.113.31"),
                        "example.org",
                        RecordType::NS,
                        ns_set("example.org", &["ns1.example.net.", "ns2.example.net."]),
                    );
                    e.transport.reply(
                        server("203.0.113.31"),
                        "ns2.example.net",
                        RecordType::A,
                        Ok(reply(2, false, Vec::new())),
                    );
                },
                None,
            ),
            ("nesting limit", nested_glueless, None),
            (
                "root referral below a top-level domain",
                |e| {
                    in_zone(e);
                    e.transport.reply(
                        server(ROOT),
                        "example.org",
                        RecordType::NS,
                        referral_to("example.org", &[("ns1.example.org", &[Z1])]),
                    );
                },
                None,
            ),
            ("glueless chain", stale_chain, Some("x.sub.example.org")),
            (
                "five lookups without glue",
                |e| chain(e, 5, Last::Answers),
                None,
            ),
            (
                "silent end of three lookups",
                |e| chain(e, 3, Last::Silent),
                None,
            ),
            ("cycle of three", |e| cycle(e, 3), None),
        ];
        for (what, setup, asked) in scenarios {
            let cold = forgetful(config(&[ROOT]));
            setup(&cold);
            let without = run(&cold, asked).await;
            let warm = engine(&[ROOT]);
            setup(&warm);
            let first = run(&warm, asked).await;
            warm.cache.clear_lists();
            let calls = warm.transport.total_calls();
            let second = run(&warm, asked).await;
            assert_eq!(first, without, "{what}");
            assert_eq!(second, without, "{what}");
            // A third run that starts from what the second one left.
            warm.cache.clear_lists();
            assert_eq!(run(&warm, asked).await, without, "{what}");
            assert!(warm.transport.total_calls() > calls, "{what}");
        }
    }

    /// The result of `discovery_of(asked)`, or of `discovery` of `example.org` without a
    /// name, as text: an error is compared with its detail.
    async fn run(e: &Engine<Fake>, asked: Option<&str>) -> String {
        let result = match asked {
            Some(asked) => e.discovery_of(&name(asked), None).await,
            None => e.discovery(&zone(), None).await,
        };
        format!("{result:?}")
    }

    /// `sub.example.org`, delegated by the servers of `example.org` to `ns.sub.example.org` at
    /// 203.0.113.3, and the way to `x.sub.example.org` and to the zone itself.
    fn sub_zone(e: &Engine<Fake>) {
        const Z3: &str = "203.0.113.3";
        in_zone(e);
        for asked in ["x.sub.example.org", "y.sub.example.org"] {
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
                e.transport.reply(
                    server(z),
                    asked,
                    RecordType::SOA,
                    referral_to("sub.example.org", &[("ns.sub.example.org", &[Z3])]),
                );
            }
            e.transport.reply(
                server(Z3),
                asked,
                RecordType::SOA,
                negative("sub.example.org", false, true),
            );
        }
        e.transport.reply(
            server(Z3),
            "sub.example.org",
            RecordType::NS,
            ns_set("sub.example.org", &["ns.sub.example.org."]),
        );
        e.transport.reply(
            server(Z3),
            "ns.sub.example.org",
            RecordType::A,
            address("ns.sub.example.org", RecordType::A, &[Z3]),
        );
    }

    /// A cut is used while it is younger than the smallest TTL of its referral, and no longer.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_cut_is_used_no_longer_than_the_ttl_of_its_referral() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        for asked in &names[1..4] {
            e.transport.reply(
                server(ORG),
                &format!("{asked}"),
                RecordType::SOA,
                crate::inspector::testing::referral_for(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                    12,
                ),
            );
        }
        e.transport.reply(
            server(ORG),
            "n0.example.org",
            RecordType::SOA,
            crate::inspector::testing::referral_for(
                "example.org",
                &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                12,
            ),
        );
        e.discovery_of(&names[0], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(11)).await;
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 1);
        tokio::time::advance(Duration::from_secs(1)).await;
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 2, "expired at the TTL of the referral");
        // Learned anew, for the TTL again.
        tokio::time::advance(Duration::from_secs(1)).await;
        e.discovery_of(&names[3], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 2);
    }

    /// With a long TTL, the life of a cut (30 s, or `ns_cache_ttl` when that is shorter) is the
    /// limit, counted from the referral: using the cut does not renew it.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_cut_expires_with_its_life_and_use_does_not_renew_it() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        e.discovery_of(&names[1], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(9)).await;
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 1);
        assert!(e.cache.cuts.holds("example.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!e.cache.cuts.holds("example.org"));
        e.discovery_of(&names[3], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG, "n3.example.org", RecordType::SOA), 1);
        // A shorter `ns_cache_ttl` is the limit.
        let mut short = config(&[ROOT]);
        short.ns_cache_ttl = Duration::from_secs(20);
        let e = Engine::new(short, Fake::default()).unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(19)).await;
        assert!(e.cache.cuts.holds("example.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!e.cache.cuts.holds("example.org"));
        // With `ns_cache_ttl` zero nothing is remembered and nothing is cached.
        let mut off = config(&[ROOT]);
        off.ns_cache_ttl = Duration::ZERO;
        let e = Engine::new(off, Fake::default()).unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 2);
        assert_eq!(e.cache.cuts.len(), 0);
    }

    /// The maintainer's bound: with an `ns_cache_ttl` of an hour and referrals of a day, a cut
    /// is used at 29 s and not at 31 s; the list cache keeps its own life.
    #[tokio::test(start_paused = true)]
    async fn a_cut_is_used_for_30_seconds_whatever_ns_cache_ttl_allows() {
        let mut long = config(&[ROOT]);
        long.ns_cache_ttl = Duration::from_secs(3600);
        let e = Engine::new(long, Fake::default()).unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(29)).await;
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG, "n1.example.org", RecordType::SOA), 0);
        tokio::time::advance(Duration::from_secs(2)).await;
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG, "n2.example.org", RecordType::SOA), 1);
        // The list of the zone, found at 0 s, is still cached: nothing is asked for it.
        let calls = e.transport.total_calls();
        e.discovery(&zone(), None).await.unwrap();
        assert_eq!(e.transport.total_calls(), calls);
    }

    /// A cut learned from the servers of a remembered cut is as old as that one: the
    /// referral of `sub.example.org` arrives at 20 s through the cut of `example.org` learned at
    /// 0 s, and both end at 30 s. The list of `sub.example.org` built on them is stamped 0 s and
    /// cached for `ns_cache_ttl` from then, as the list cache does.
    #[tokio::test(start_paused = true)]
    async fn a_cut_learned_through_a_remembered_one_is_as_old_as_it() {
        let e = engine(&[ROOT]);
        sub_zone(&e);
        e.discovery(&zone(), None).await.unwrap();
        tokio::time::advance(Duration::from_secs(20)).await;
        let found = e
            .discovery_of(&name("x.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &name("sub.example.org"));
        assert_eq!(
            asked_about(&e, ORG, "x.sub.example.org", RecordType::SOA),
            0
        );
        assert!(e.cache.cuts.holds("sub.example.org"));
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(e.cache.cuts.holds("sub.example.org"));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(!e.cache.cuts.holds("sub.example.org"));
        assert!(!e.cache.cuts.holds("example.org"));
        // The list: cached until 300 s from the oldest referral, then found again.
        tokio::time::advance(Duration::from_secs(269)).await;
        let calls = e.transport.total_calls();
        assert_eq!(
            e.discovery(&name("sub.example.org"), None).await.unwrap(),
            found
        );
        assert_eq!(e.transport.total_calls(), calls, "the list is cached");
        tokio::time::advance(Duration::from_secs(1)).await;
        let again = e
            .discovery_of(&name("y.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(again, found);
        assert_eq!(
            asked_about(&e, ORG, "y.sub.example.org", RecordType::SOA),
            1
        );
        assert!(asked_about(&e, "203.0.113.3", "sub.example.org", RecordType::NS) >= 2);
    }

    /// A delegation changed at the parent is seen once the life of the remembered cut (30 s)
    /// has passed since it was learned, so at most that long after the change; without the
    /// memory it is seen at once. The lists are emptied before each discovery: the list cache
    /// keeps a list for `ns_cache_ttl`, with or without the memory.
    #[tokio::test(start_paused = true)]
    async fn a_changed_delegation_is_seen_once_the_life_of_a_cut_has_passed() {
        const Z4: &str = "203.0.113.4";
        const OLD: &str = "203.0.113.5";
        const NEW: &str = "203.0.113.6";
        // `other.example.org` is delegated by the servers of `example.org`: the old ones to
        // the server at OLD, the new ones to the server at NEW.
        let child = |e: &Engine<Fake>, at: &str, to: &str| {
            e.transport.reply(
                server(at),
                "other.example.org",
                RecordType::NS,
                referral_to("other.example.org", &[("ns.other.example.org", &[to])]),
            );
        };
        let serving = |e: &Engine<Fake>, at: &str| {
            e.transport.reply(
                server(at),
                "other.example.org",
                RecordType::NS,
                ns_set("other.example.org", &["ns.other.example.org."]),
            );
            e.transport.reply(
                server(at),
                "ns.other.example.org",
                RecordType::A,
                address("ns.other.example.org", RecordType::A, &[at]),
            );
        };
        let change = |e: &Engine<Fake>| {
            e.transport.reply(
                server(ORG),
                "other.example.org",
                RecordType::NS,
                referral_to("example.org", &[("ns4.example.org", &[Z4])]),
            );
            child(e, Z4, NEW);
        };
        for remembering in [true, false] {
            let e = if remembering {
                engine(&[ROOT])
            } else {
                forgetful(config(&[ROOT]))
            };
            in_zone(&e);
            root_refers_to_org(&e, "other.example.org", RecordType::NS);
            e.transport.reply(
                server(ORG),
                "other.example.org",
                RecordType::NS,
                referral_to(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                ),
            );
            for z in [Z1, Z2] {
                child(&e, z, OLD);
            }
            serving(&e, OLD);
            serving(&e, NEW);
            e.discovery(&zone(), None).await.unwrap();
            tokio::time::advance(Duration::from_secs(1)).await;
            change(&e);
            tokio::time::advance(Duration::from_secs(28)).await;
            e.cache.clear_lists();
            let seen = e.discovery(&name("other.example.org"), None).await.unwrap();
            let expected = if remembering { OLD } else { NEW };
            assert_eq!(
                seen.servers()[0].addr,
                Some(server(expected)),
                "{remembering}"
            );
            if remembering {
                tokio::time::advance(Duration::from_secs(1)).await;
                e.cache.clear_lists();
                let seen = e.discovery(&name("other.example.org"), None).await.unwrap();
                assert_eq!(seen.servers()[0].addr, Some(server(NEW)));
            }
        }
    }

    /// A remembered cut gets its servers from its glue with the address policy of the moment
    /// it is used: an address the policy refuses is not asked from the memory either, and
    /// whether a private one is asked is the engine's setting, not the one of the engine that
    /// learned the cut.
    #[tokio::test(start_paused = true)]
    async fn the_address_policy_applies_to_remembered_glue_when_it_is_used() {
        use crate::inspector::testing::wire;
        // Learned from a referral whose glue holds a refused address: neither run asks it.
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        for asked in &names[..2] {
            e.transport.reply(
                server(ORG),
                &format!("{asked}"),
                RecordType::SOA,
                referral_to(
                    "example.org",
                    &[
                        ("ns1.example.org", &["10.0.0.1", Z1]),
                        ("ns2.example.org", &["127.0.0.1", Z2]),
                    ],
                ),
            );
        }
        e.discovery_of(&names[0], None).await.unwrap();
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 1);
        assert!(!asked(&e).contains(&server("10.0.0.1")));
        assert!(!asked(&e).contains(&server("127.0.0.1")));

        // A cut remembered with private glue only, as if another policy had been in force
        // when it was learned.
        let private = |e: &Engine<Fake>| {
            let now = Instant::now();
            e.cache.cuts.remember(
                &wire("example.org"),
                Delegation {
                    names: vec![TargetName::parse("ns1.example.org").unwrap()],
                    glue: vec![(wire("ns1.example.org"), "10.0.0.1".parse().unwrap())],
                    left_out: None,
                },
                org_source(),
                Lifetime {
                    learned: now,
                    basis: now,
                    ttl: 86_400,
                    limit: Duration::from_secs(300),
                },
            );
            root_refers_to_org(e, "example.org", RecordType::NS);
        };
        // By default the address is refused at use: nothing is asked of the zone, and the
        // delegation's rows say why, as without the memory.
        let e = engine(&[ROOT]);
        private(&e);
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::unasked(
                ns("ns1.example.org."),
                Some(server("10.0.0.1")),
                NotAsked::AddressRefused(AddressRefusal::Private)
            )]
        );
        assert_eq!(asked(&e), vec![server(ROOT)]);
        // Allowed by the engine that uses it: the address is asked.
        let mut allowing = config(&[ROOT]);
        allowing.allow_private_addresses = true;
        let e = Engine::new(allowing, Fake::default()).unwrap();
        private(&e);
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
        assert_eq!(
            e.name_servers(&zone()).await.unwrap(),
            vec![NameServer::new(ns("ns1.example.org."), server("10.0.0.1"))]
        );
        assert_eq!(asked(&e), vec![server("10.0.0.1"), server(ROOT)]);
    }

    /// The first question of every discovery goes to the root, also when the cuts below are
    /// remembered: a network that starts answering at the root's addresses unlike a root
    /// server (from data of its own with authority, as a resolver, or not at all) is the same
    /// `RootUnreachable` as without the memory, and the remembered cuts are not used.
    #[tokio::test(start_paused = true)]
    async fn remembered_cuts_do_not_bypass_the_root() {
        let intercepted = [
            (
                "local data",
                Behavior::Seq(vec![negative("example.org", false, true)]),
            ),
            (
                "resolver",
                Behavior::Seq(vec![Ok(reply(0, false, Vec::new()))]),
            ),
            ("silent", Behavior::Hang),
        ];
        for (what, behavior) in intercepted {
            let mut results = Vec::new();
            for remembering in [true, false] {
                let mut remembered_failure = config(&[ROOT]);
                remembered_failure.root_unreachable_ttl = Duration::from_secs(60);
                let e = if remembering {
                    Engine::new(remembered_failure, Fake::default()).unwrap()
                } else {
                    forgetful(remembered_failure)
                };
                let names = twenty(&e);
                e.discovery_of(&names[0], None).await.unwrap();
                e.transport.on(
                    server(ROOT),
                    "n1.example.org",
                    RecordType::SOA,
                    behavior.clone(),
                );
                let err = e.discovery_of(&names[1], None).await.unwrap_err();
                assert_eq!(cause(&err), DiscoveryFailure::RootUnreachable, "{what}");
                assert_eq!(unlike_a_root(&err), what != "silent", "{what}");
                if what == "local data" {
                    assert!(detail(&err).contains(NOT_FROM_A_ROOT), "{err:?}");
                }
                // Nothing below the root was asked about the name.
                for below in [ORG, Z1, Z2] {
                    assert_eq!(asked_about(&e, below, "n1.example.org", RecordType::SOA), 0);
                }
                // The failure is remembered and ends the next discovery at once, whatever cuts
                // are remembered.
                let calls = e.transport.total_calls();
                let err = e.discovery_of(&names[2], None).await.unwrap_err();
                assert!(remembered(&err).is_some(), "{what}");
                assert_eq!(e.transport.total_calls(), calls);
                results.push(format!("{err:?}"));
            }
            assert_eq!(results[0], results[1], "{what}");
        }
    }

    /// A remembered cut none of whose servers gives a usable answer is not used again: the
    /// next discovery asks its parent. Nothing is remembered of the failure itself.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_cut_whose_servers_all_fail_is_forgotten() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "n1.example.org",
                RecordType::SOA,
                Ok(reply(5, false, Vec::new())),
            );
        }
        // The remembered cut is dropped and learned again from the parent, which gives the
        // same delegation: the refusing servers are not asked a second time, and the
        // delegation is the list, as without the memory.
        let found = e.discovery_of(&names[1], None).await.unwrap();
        assert!(found.from_delegation());
        assert_eq!(asked_about(&e, ORG, "n1.example.org", RecordType::SOA), 1);
        for z in [Z1, Z2] {
            assert_eq!(asked_about(&e, z, "n1.example.org", RecordType::SOA), 1);
        }
        let cold = forgetful(config(&[ROOT]));
        twenty(&cold);
        for z in [Z1, Z2] {
            cold.transport.reply(
                server(z),
                "n1.example.org",
                RecordType::SOA,
                Ok(reply(5, false, Vec::new())),
            );
        }
        assert_eq!(cold.discovery_of(&names[1], None).await.unwrap(), found);
    }

    /// Discoveries that run at the same moment read and fill the memory together and give
    /// what the same discoveries give one by one without it.
    #[tokio::test(start_paused = true)]
    async fn discoveries_at_once_give_what_they_give_one_by_one() {
        let alone = forgetful(config(&[ROOT]));
        let names = twenty(&alone);
        sub_zone(&alone);
        let mut asked: Vec<DomainName> = names.clone();
        asked.push(name("x.sub.example.org"));
        asked.push(name("y.sub.example.org"));
        let mut one_by_one = Vec::new();
        for each in &asked {
            one_by_one.push(format!("{:?}", alone.discovery_of(each, None).await));
        }

        let together = engine(&[ROOT]);
        twenty(&together);
        sub_zone(&together);
        *together.transport.delay.lock().unwrap() = Duration::from_millis(10);
        for round in 0..2 {
            let results = futures_util::future::join_all(
                asked.iter().map(|each| together.discovery_of(each, None)),
            )
            .await;
            let results: Vec<String> = results.iter().map(|each| format!("{each:?}")).collect();
            assert_eq!(results, one_by_one, "round {round}");
            together.cache.clear_lists();
        }
        assert!(
            together
                .transport
                .peak
                .load(std::sync::atomic::Ordering::SeqCst)
                > 1
        );
    }

    // -----------------------------------------------------------------------------------------
    // Delegations remembered between discoveries: what the review of the first version found

    /// No glue.
    const NONE: &[&str] = &[];

    fn put(
        e: &Engine<Fake>,
        at: &str,
        asked: &str,
        rtype: RecordType,
        answer: Result<Reply, Failure>,
    ) {
        e.transport.reply(server(at), asked, rtype, answer);
    }

    const NET_REFERRAL: &[(&str, &[&str])] = &[("a.nic.net", &[NET])];
    const COM: &str = "198.51.100.12";
    const INFO: &str = "198.51.100.13";

    /// `example.org` is served at Z1 by `ns1.sub.example.net`, which nobody gives glue for:
    /// its zone `sub.example.net` is delegated by `example.net`, whose server
    /// `ns.example.com` has no glue either, and `example.com` is served by `ns.example.info`,
    /// for which only `info` has glue. The address of the zone's server is three lookups deep,
    /// one more than the nesting limit.
    fn nested_glueless(e: &Engine<Fake>) {
        const EI: &str = "203.0.113.51";
        const EC: &str = "203.0.113.52";
        const SN: &str = "203.0.113.53";
        let a = RecordType::A;
        put(
            e,
            ROOT,
            "example.org",
            RecordType::NS,
            referral_to("org", &[("a.nic.org", &[ORG])]),
        );
        put(
            e,
            ORG,
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns1.sub.example.net", NONE)]),
        );
        put(
            e,
            ROOT,
            "ns1.sub.example.net",
            a,
            referral_to("net", NET_REFERRAL),
        );
        put(
            e,
            NET,
            "ns1.sub.example.net",
            a,
            referral_to("example.net", &[("ns.example.com", NONE)]),
        );
        put(
            e,
            ROOT,
            "ns.example.com",
            a,
            referral_to("com", &[("a.nic.com", &[COM])]),
        );
        put(
            e,
            COM,
            "ns.example.com",
            a,
            referral_to("example.com", &[("ns.example.info", NONE)]),
        );
        put(
            e,
            ROOT,
            "ns.example.info",
            a,
            referral_to("info", &[("a.nic.info", &[INFO])]),
        );
        put(
            e,
            INFO,
            "ns.example.info",
            a,
            referral_to("example.info", &[("ns.example.info", &[EI])]),
        );
        put(
            e,
            EI,
            "ns.example.info",
            a,
            address("ns.example.info", a, &[EI]),
        );
        put(
            e,
            EI,
            "ns.example.com",
            a,
            address("ns.example.com", a, &[EC]),
        );
        put(
            e,
            EC,
            "ns1.sub.example.net",
            a,
            referral_to("sub.example.net", &[("ns.sub.example.net", &[SN])]),
        );
        put(
            e,
            SN,
            "ns1.sub.example.net",
            a,
            address("ns1.sub.example.net", a, &[Z1]),
        );
        put(
            e,
            Z1,
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.sub.example.net."]),
        );
    }

    /// The nesting limit used to make the first discovery of [`nested_glueless`] give up on
    /// the address of the zone's server and take the delegation for the list, while a later
    /// one, starting below a remembered cut, needed one lookup less and read the zone's own NS
    /// set. Now the lookup the limit stops is made from the outermost level and the server
    /// tried again: both find the zone's own NS set.
    #[tokio::test(start_paused = true)]
    async fn the_nesting_limit_does_not_make_a_result_depend_on_what_is_remembered() {
        let expected = vec![NameServer::new(ns("ns1.sub.example.net."), server(Z1))];
        let cold = forgetful(config(&[ROOT]));
        nested_glueless(&cold);
        let found = cold.discovery(&zone(), None).await.unwrap();
        assert!(!found.from_delegation());
        assert_eq!(found.servers(), expected);
        assert_eq!(cold.cache.len(), 1, "the zone's own list is cached");

        let warm = engine(&[ROOT]);
        nested_glueless(&warm);
        let first = warm.discovery(&zone(), None).await.unwrap();
        warm.cache.clear_lists();
        let calls = warm.transport.total_calls();
        let second = warm.discovery(&zone(), None).await.unwrap();
        assert_eq!(first, found);
        assert_eq!(second, found);
        assert!(
            warm.transport.total_calls() - calls < calls,
            "the second asks less"
        );
    }

    const P1: &str = "203.0.113.41";
    const P2: &str = "203.0.113.42";
    const X1: &str = "203.0.113.43";
    const X2: &str = "203.0.113.44";
    const S1: &str = "203.0.113.45";
    const S2: &str = "203.0.113.46";

    /// `sub.example.org` as the server at `x` delegates it, to `ns.sub.example.org` at `s`,
    /// which serves it, for the names `x.sub.example.org` and `y.sub.example.org`.
    fn sub_at(e: &Engine<Fake>, x: &str, s: &str) {
        for asked in ["x.sub.example.org", "y.sub.example.org"] {
            put(
                e,
                x,
                asked,
                RecordType::SOA,
                referral_to("sub.example.org", &[("ns.sub.example.org", &[s])]),
            );
            put(
                e,
                s,
                asked,
                RecordType::SOA,
                negative("sub.example.org", false, true),
            );
        }
        put(
            e,
            x,
            "sub.example.org",
            RecordType::NS,
            referral_to("sub.example.org", &[("ns.sub.example.org", &[s])]),
        );
        put(
            e,
            s,
            "sub.example.org",
            RecordType::NS,
            ns_set("sub.example.org", &["ns.sub.example.org."]),
        );
        put(
            e,
            s,
            "ns.sub.example.org",
            RecordType::A,
            address("ns.sub.example.org", RecordType::A, &[s]),
        );
    }

    /// The way from the root to `example.org`, served by `ns1.provider.net` without glue, for
    /// the names below `sub.example.org`.
    fn to_example_org_via_provider(e: &Engine<Fake>) {
        for asked in ["x.sub.example.org", "y.sub.example.org", "sub.example.org"] {
            let rtype = if asked == "sub.example.org" {
                RecordType::NS
            } else {
                RecordType::SOA
            };
            put(
                e,
                ROOT,
                asked,
                rtype,
                referral_to("org", &[("a.nic.org", &[ORG])]),
            );
            put(
                e,
                ORG,
                asked,
                rtype,
                referral_to("example.org", &[("ns1.provider.net", NONE)]),
            );
        }
        put(
            e,
            ROOT,
            "ns1.provider.net",
            RecordType::A,
            referral_to("net", NET_REFERRAL),
        );
    }

    /// One lookup through a remembered cut (F1 of the review): `provider.net` is remembered
    /// at 0 s, served at P1, where `ns1.provider.net` is X1, which delegates
    /// `sub.example.org` to S1. At 1 s `net` moves `provider.net` to P2, where
    /// `ns1.provider.net` is X2, which delegates it to S2. The old servers keep answering.
    fn stale_lookup(e: &Engine<Fake>) {
        to_example_org_via_provider(e);
        put(
            e,
            ROOT,
            "provider.net",
            RecordType::NS,
            referral_to("net", NET_REFERRAL),
        );
        let delegate = |e: &Engine<Fake>, p: &str| {
            for asked in ["provider.net", "ns1.provider.net"] {
                let rtype = if asked == "provider.net" {
                    RecordType::NS
                } else {
                    RecordType::A
                };
                put(
                    e,
                    NET,
                    asked,
                    rtype,
                    referral_to("provider.net", &[("ns.provider.net", &[p])]),
                );
            }
        };
        delegate(e, P1);
        for (p, x) in [(P1, X1), (P2, X2)] {
            put(
                e,
                p,
                "provider.net",
                RecordType::NS,
                ns_set("provider.net", &["ns.provider.net."]),
            );
            put(
                e,
                p,
                "ns.provider.net",
                RecordType::A,
                address("ns.provider.net", RecordType::A, &[p]),
            );
            put(
                e,
                p,
                "ns1.provider.net",
                RecordType::A,
                address("ns1.provider.net", RecordType::A, &[x]),
            );
        }
        sub_at(e, X1, S1);
        sub_at(e, X2, S2);
    }

    fn move_provider(e: &Engine<Fake>) {
        for asked in ["provider.net", "ns1.provider.net"] {
            let rtype = if asked == "provider.net" {
                RecordType::NS
            } else {
                RecordType::A
            };
            put(
                e,
                NET,
                asked,
                rtype,
                referral_to("provider.net", &[("ns.provider.net", &[P2])]),
            );
        }
    }

    /// What is found through a server whose address was looked up through a remembered cut is
    /// no younger than that cut: the delegation that changed at 1 s is followed once the cut
    /// ends at 30 s, and the list found through the old one is stamped 0 s and not served
    /// after 300 s.
    #[tokio::test(start_paused = true)]
    async fn a_cut_learned_from_a_server_found_through_a_remembered_cut_is_as_old_as_that_cut() {
        let e = engine(&[ROOT]);
        stale_lookup(&e);
        e.discovery(&name("provider.net"), None).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        move_provider(&e);
        tokio::time::advance(Duration::from_secs(28)).await;
        let found = e
            .discovery_of(&name("x.sub.example.org"), None)
            .await
            .unwrap();
        // Within the life of the cut the old delegation is still followed.
        assert_eq!(found.servers()[0].addr, Some(server(S1)));
        // A cut learned from a server whose address was looked up is not remembered (its
        // chain is not glue alone); the list found through the old delegation is stamped with
        // the age of the remembered cut the lookup went through.
        assert!(!e.cache.cuts.holds("sub.example.org"));
        let calls = e.transport.total_calls();
        tokio::time::advance(Duration::from_secs(270)).await;
        e.discovery(&name("sub.example.org"), None).await.unwrap();
        assert_eq!(
            e.transport.total_calls(),
            calls,
            "the list is cached until 300 s"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!e.cache.cuts.holds("sub.example.org"));
        let found = e
            .discovery_of(&name("y.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.servers()[0].addr, Some(server(S2)));
        let listed = e.discovery(&name("sub.example.org"), None).await.unwrap();
        assert_eq!(listed.servers()[0].addr, Some(server(S2)));
    }

    /// The same through two lookups: `ns1.provider.net` is served by `ns.dns.com`, which
    /// nobody gives glue for, and it is `dns.com` that is remembered at 0 s and moves at 1 s
    /// (D1 to D2; the old server still answers with the old address of `ns1.provider.net`).
    fn stale_chain(e: &Engine<Fake>) {
        const D1: &str = "203.0.113.47";
        const D2: &str = "203.0.113.48";
        to_example_org_via_provider(e);
        put(
            e,
            NET,
            "ns1.provider.net",
            RecordType::A,
            referral_to("provider.net", &[("ns.dns.com", NONE)]),
        );
        for asked in ["dns.com", "ns.dns.com"] {
            let rtype = if asked == "dns.com" {
                RecordType::NS
            } else {
                RecordType::A
            };
            put(
                e,
                ROOT,
                asked,
                rtype,
                referral_to("com", &[("a.nic.com", &[COM])]),
            );
            put(
                e,
                COM,
                asked,
                rtype,
                referral_to("dns.com", &[("ns.dns.com", &[D1])]),
            );
        }
        for (d, x) in [(D1, X1), (D2, X2)] {
            put(
                e,
                d,
                "dns.com",
                RecordType::NS,
                ns_set("dns.com", &["ns.dns.com."]),
            );
            put(
                e,
                d,
                "ns.dns.com",
                RecordType::A,
                address("ns.dns.com", RecordType::A, &[d]),
            );
            put(
                e,
                d,
                "ns1.provider.net",
                RecordType::A,
                address("ns1.provider.net", RecordType::A, &[x]),
            );
        }
        sub_at(e, X1, S1);
        sub_at(e, X2, S2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cut_found_through_two_lookups_is_as_old_as_the_oldest_cut_behind_them() {
        let e = engine(&[ROOT]);
        stale_chain(&e);
        e.discovery(&name("dns.com"), None).await.unwrap();
        tokio::time::advance(Duration::from_secs(1)).await;
        for asked in ["dns.com", "ns.dns.com"] {
            let rtype = if asked == "dns.com" {
                RecordType::NS
            } else {
                RecordType::A
            };
            put(
                &e,
                COM,
                asked,
                rtype,
                referral_to("dns.com", &[("ns.dns.com", &["203.0.113.48"])]),
            );
        }
        tokio::time::advance(Duration::from_secs(28)).await;
        let found = e
            .discovery_of(&name("x.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.servers()[0].addr, Some(server(S1)));
        tokio::time::advance(Duration::from_secs(272)).await;
        assert!(!e.cache.cuts.holds("sub.example.org"));
        let found = e
            .discovery_of(&name("y.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.servers()[0].addr, Some(server(S2)));
    }

    /// An interceptor at the root's address that answers one discovery with a plausible
    /// referral, to a `net` of its own, cannot be told from the root then (as before the
    /// memory). What its servers said is not used by a later discovery whose root referral is
    /// the real one: the cut learned under its `net` is not recalled under the real `net`.
    #[tokio::test(start_paused = true)]
    async fn what_an_undetected_interceptor_said_is_not_used_after_it() {
        const FAKE: &str = "203.0.113.60";
        const EVIL: &str = "203.0.113.66";
        const REAL: &str = "203.0.113.80";
        let setup = |e: &Engine<Fake>| {
            put(
                e,
                ROOT,
                "provider.net",
                RecordType::NS,
                referral_to("net", &[("a.nic.net", &[FAKE])]),
            );
            put(
                e,
                FAKE,
                "provider.net",
                RecordType::NS,
                referral_to("provider.net", &[("ns.provider.net", &[EVIL])]),
            );
            put(
                e,
                ROOT,
                "ns.provider.net",
                RecordType::A,
                referral_to("net", NET_REFERRAL),
            );
            put(
                e,
                NET,
                "ns.provider.net",
                RecordType::A,
                referral_to("provider.net", &[("ns.provider.net", &[REAL])]),
            );
            put(
                e,
                ROOT,
                "other.org",
                RecordType::NS,
                referral_to("org", &[("a.nic.org", &[ORG])]),
            );
            put(
                e,
                ORG,
                "other.org",
                RecordType::NS,
                referral_to("other.org", &[("ns.provider.net", NONE)]),
            );
            for at in [EVIL, REAL] {
                put(
                    e,
                    at,
                    "provider.net",
                    RecordType::NS,
                    ns_set("provider.net", &["ns.provider.net."]),
                );
                put(
                    e,
                    at,
                    "ns.provider.net",
                    RecordType::A,
                    address("ns.provider.net", RecordType::A, &[at]),
                );
                put(
                    e,
                    at,
                    "other.org",
                    RecordType::NS,
                    ns_set("other.org", &["ns.provider.net."]),
                );
            }
        };
        let e = engine(&[ROOT]);
        setup(&e);
        let intercepted = e.discovery(&name("provider.net"), None).await.unwrap();
        assert_eq!(intercepted.servers()[0].addr, Some(server(EVIL)));
        assert!(e.cache.cuts.holds("provider.net"));
        tokio::time::advance(Duration::from_secs(10)).await;
        let found = e.discovery(&name("other.org"), None).await.unwrap();
        assert_eq!(found.servers()[0].addr, Some(server(REAL)));
        let cold = forgetful(config(&[ROOT]));
        setup(&cold);
        cold.discovery(&name("provider.net"), None).await.unwrap();
        assert_eq!(
            cold.discovery(&name("other.org"), None).await.unwrap(),
            found
        );
    }

    /// A discovery in which a root address answers unlike a root server, here in a later walk
    /// than the first, takes back what it stored and stores nothing more.
    #[tokio::test(start_paused = true)]
    async fn a_discovery_in_which_the_root_answered_unlike_a_root_leaves_nothing_behind() {
        let e = engine(&[ROOT]);
        out_of_zone(&e);
        put(
            &e,
            ROOT,
            "ns1.example.net",
            RecordType::A,
            address("ns1.example.net", RecordType::A, &["203.0.113.31"]),
        );
        e.transport.reply(
            server("203.0.113.66"),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.net."]),
        );
        let result = e.discovery(&zone(), None).await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(e.cache.cuts.len(), 0);
        let cold = forgetful(config(&[ROOT]));
        out_of_zone(&cold);
        put(
            &cold,
            ROOT,
            "ns1.example.net",
            RecordType::A,
            address("ns1.example.net", RecordType::A, &["203.0.113.31"]),
        );
        assert_eq!(
            format!("{result:?}"),
            format!("{:?}", cold.discovery(&zone(), None).await)
        );
    }

    /// Real root servers delegate top-level domains only. A root referral straight to a deeper
    /// cut is followed, as before, and neither it nor what lies below it is remembered.
    #[tokio::test(start_paused = true)]
    async fn a_root_referral_below_a_top_level_domain_is_followed_and_not_remembered() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        put(
            &e,
            ROOT,
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns1.example.org", &[Z1])]),
        );
        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(found.servers().len(), 2);
        assert_eq!(e.cache.cuts.len(), 0);
        assert!(!asked(&e).contains(&server(ORG)));
        // Nor what lies below it: `sub.example.org`, which its servers delegate.
        let e = engine(&[ROOT]);
        sub_zone(&e);
        put(
            &e,
            ROOT,
            "x.sub.example.org",
            RecordType::SOA,
            referral_to("example.org", &[("ns1.example.org", &[Z1])]),
        );
        let found = e
            .discovery_of(&name("x.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &name("sub.example.org"));
        assert_eq!(e.cache.cuts.len(), 0);
    }

    /// A remembered cut whose servers stay silent over full timeouts is dropped and learned
    /// again from the parent. When the parent gives the same delegation, the silent servers are
    /// not asked a second time and the result is the one without the memory.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_cut_whose_servers_are_silent_is_learned_again() {
        let silence = |e: &Engine<Fake>| {
            for z in [Z1, Z2] {
                e.transport
                    .on(server(z), "n1.example.org", RecordType::SOA, Behavior::Hang);
            }
        };
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        silence(&e);
        let started = Instant::now();
        let found = e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert!(found.from_delegation());
        assert_eq!(asked_about(&e, ORG, "n1.example.org", RecordType::SOA), 1);
        for z in [Z1, Z2] {
            assert_eq!(asked_about(&e, z, "n1.example.org", RecordType::SOA), 1);
        }
        let cold = forgetful(config(&[ROOT]));
        twenty(&cold);
        cold.discovery_of(&names[0], None).await.unwrap();
        silence(&cold);
        let started = Instant::now();
        assert_eq!(cold.discovery_of(&names[1], None).await.unwrap(), found);
        assert_eq!(started.elapsed(), Duration::from_secs(6));
    }

    /// The usual move of a zone: the parent delegates it to new servers and the old ones go
    /// silent. The discovery that finds the remembered servers silent learns the delegation
    /// again from the parent and returns the new servers, after one round of timeouts; the next
    /// one asks nothing of the old servers.
    #[tokio::test(start_paused = true)]
    async fn a_zone_whose_old_servers_went_silent_is_found_at_its_new_servers() {
        const Z3: &str = "203.0.113.3";
        let moved = |e: &Engine<Fake>| {
            e.transport.reply(
                server(ORG),
                "example.org",
                RecordType::NS,
                referral_to("example.org", &[("ns3.example.org", &[Z3])]),
            );
            e.transport.reply(
                server(Z3),
                "example.org",
                RecordType::NS,
                ns_set("example.org", &["ns3.example.org."]),
            );
            e.transport.reply(
                server(Z3),
                "ns3.example.org",
                RecordType::A,
                address("ns3.example.org", RecordType::A, &[Z3]),
            );
            for z in [Z1, Z2] {
                e.transport
                    .on(server(z), "example.org", RecordType::NS, Behavior::Hang);
            }
        };
        let expected = vec![NameServer::new(ns("ns3.example.org."), server(Z3))];
        let e = engine(&[ROOT]);
        in_zone(&e);
        e.discovery(&zone(), None).await.unwrap();
        tokio::time::advance(Duration::from_secs(10)).await;
        moved(&e);
        e.cache.clear_lists();
        let started = Instant::now();
        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(started.elapsed(), Duration::from_secs(6));
        assert_eq!(found.servers(), expected);
        assert!(!found.from_delegation());
        e.cache.clear_lists();
        let started = Instant::now();
        let calls = (asked_at(&e, Z1), asked_at(&e, Z2));
        assert_eq!(e.discovery(&zone(), None).await.unwrap(), found);
        assert_eq!(started.elapsed(), Duration::ZERO);
        assert_eq!((asked_at(&e, Z1), asked_at(&e, Z2)), calls);
        // Without the memory: the same list at once.
        let cold = forgetful(config(&[ROOT]));
        in_zone(&cold);
        moved(&cold);
        assert_eq!(cold.discovery(&zone(), None).await.unwrap(), found);
    }

    /// A call whose deadline ends the walk at a remembered cut says nothing about its servers:
    /// the cut stays.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_that_cuts_a_walk_short_forgets_nothing() {
        let e = engine(&[ROOT]);
        in_zone(&e);
        e.discovery(&zone(), None).await.unwrap();
        for z in [Z1, Z2] {
            e.transport
                .on(server(z), "example.org", RecordType::NS, Behavior::Hang);
        }
        e.cache.clear_lists();
        let err = e
            .discovery(&zone(), Some(Instant::now() + Duration::from_secs(1)))
            .await
            .unwrap_err();
        assert_eq!(cause(&err), DiscoveryFailure::TimedOut);
        assert!(e.cache.cuts.holds("example.org"));
        assert_eq!(asked_about(&e, ORG, "example.org", RecordType::NS), 1);
    }

    /// Two root servers that list the same delegation of `org` in another order, one of them
    /// without part of the glue, share the memory: the servers of `org` are asked at most twice
    /// for twenty names, whichever root answers.
    #[tokio::test(start_paused = true)]
    async fn root_servers_that_order_a_delegation_differently_share_the_memory() {
        const ROOT2: &str = "198.51.100.2";
        const ORG2: &str = "198.51.100.20";
        let e = engine(&[ROOT, ROOT2]);
        let names = twenty(&e);
        for asked in &names {
            let asked = format!("{asked}");
            e.transport.reply(
                server(ROOT),
                &asked,
                RecordType::SOA,
                referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.org", &[ORG2])]),
            );
            e.transport.reply(
                server(ROOT2),
                &asked,
                RecordType::SOA,
                referral_to("org", &[("b.nic.org", NONE), ("a.nic.org", &[ORG])]),
            );
            e.transport.reply(
                server(ORG2),
                &asked,
                RecordType::SOA,
                referral_to(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                ),
            );
        }
        for asked in &names {
            e.discovery_of(asked, None).await.unwrap();
        }
        // Once if the root with the whole glue answered first; twice if the one with less did,
        // since a delegation stored without glue that the root gives now is not admitted.
        assert!(asked_at(&e, ORG) + asked_at(&e, ORG2) <= 2);
        assert_eq!(asked_at(&e, ROOT) + asked_at(&e, ROOT2), 20);
    }

    /// A discovery that took a cut from the memory and failed at it forgets only that stored
    /// referral: one another discovery stored meanwhile stays.
    #[tokio::test(start_paused = true)]
    async fn a_failed_cut_forgets_only_the_referral_it_took() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        for z in [Z1, Z2] {
            e.transport.reply(
                server(z),
                "n1.example.org",
                RecordType::SOA,
                Ok(reply(5, false, Vec::new())),
            );
            e.transport.slow(server(z), Duration::from_secs(1));
        }
        let fresh = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let now = Instant::now();
            e.cache.cuts.remember(
                &crate::inspector::testing::wire("example.org"),
                Delegation {
                    names: vec![TargetName::parse("ns1.example.org").unwrap()],
                    glue: vec![(
                        crate::inspector::testing::wire("ns1.example.org"),
                        Z1.parse().unwrap(),
                    )],
                    left_out: None,
                },
                org_source(),
                Lifetime {
                    learned: now,
                    basis: now,
                    ttl: 86_400,
                    limit: Duration::from_secs(300),
                },
            )
        };
        let (found, stored) = tokio::join!(e.discovery_of(&names[1], None), fresh);
        assert!(found.unwrap().from_delegation());
        assert!(stored.is_some());
        assert!(e.cache.cuts.holds("example.org"));
    }

    /// A cut that expires while a discovery uses it makes what the discovery stores expire
    /// with it: the zone of the name is found again by the next call. With an `ns_cache_ttl`
    /// of 20 s, shorter than the life of a cut, the list cache and the cut end together.
    #[tokio::test(start_paused = true)]
    async fn what_a_discovery_stores_expires_with_a_cut_that_expired_under_it() {
        let mut short = config(&[ROOT]);
        short.ns_cache_ttl = Duration::from_secs(20);
        let e = Engine::new(short, Fake::default()).unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        tokio::time::advance(Duration::from_secs(19)).await;
        for z in [Z1, Z2] {
            e.transport.slow(server(z), Duration::from_secs(2));
        }
        let started = Instant::now();
        e.discovery_of(&names[1], None).await.unwrap();
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "it ended after 20 s"
        );
        e.transport.slow(server(Z1), Duration::ZERO);
        e.transport.slow(server(Z2), Duration::ZERO);
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_about(&e, ROOT, "n1.example.org", RecordType::SOA), 2);
    }

    /// With `ns_cache_ttl` as large as it goes, cuts live as long as their TTL, and nothing
    /// overflows.
    #[tokio::test(start_paused = true)]
    async fn an_unbounded_ns_cache_ttl_leaves_the_ttl_of_a_referral_as_the_bound() {
        let mut long = config(&[ROOT]);
        long.ns_cache_ttl = Duration::MAX;
        let e = Engine::new(long, Fake::default()).unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 1);
        tokio::time::advance(Duration::from_secs(86_400)).await;
        assert!(!e.cache.cuts.holds("example.org"));
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_at(&e, ORG), 2);
        // The list is cached as before.
        let calls = e.transport.total_calls();
        e.discovery(&zone(), None).await.unwrap();
        assert_eq!(e.transport.total_calls(), calls);
    }

    /// A list found through a cut whose referral had a short TTL is cached for `ns_cache_ttl`
    /// counted from the arrival of that referral, not for the TTL.
    #[tokio::test(start_paused = true)]
    async fn a_list_found_through_a_short_lived_cut_is_cached_from_its_arrival() {
        let e = engine(&[ROOT]);
        sub_zone(&e);
        for asked in ["example.org", "x.sub.example.org", "y.sub.example.org"] {
            let rtype = if asked == "example.org" {
                RecordType::NS
            } else {
                RecordType::SOA
            };
            put(
                &e,
                ORG,
                asked,
                rtype,
                crate::inspector::testing::referral_for(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                    12,
                ),
            );
        }
        e.discovery(&zone(), None).await.unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        e.discovery_of(&name("x.sub.example.org"), None)
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(!e.cache.cuts.holds("example.org"));
        tokio::time::advance(Duration::from_secs(287)).await;
        let calls = e.transport.total_calls();
        e.discovery(&name("sub.example.org"), None).await.unwrap();
        assert_eq!(e.transport.total_calls(), calls, "cached until 300 s");
        tokio::time::advance(Duration::from_secs(1)).await;
        e.discovery_of(&name("y.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(
            asked_about(&e, "203.0.113.3", "sub.example.org", RecordType::NS),
            2,
            "discovered again at 300 s"
        );
    }

    /// A transport over real sockets that sends a question for one address to another: the
    /// servers a referral names are on port 53, the mock servers are not.
    struct Redirect {
        inner: crate::inspector::exchange::NetTransport,
        to: Vec<(SocketAddr, SocketAddr)>,
    }

    impl Transport for Redirect {
        async fn exchange(&self, server: SocketAddr, ask: &Ask) -> Result<Reply, Failure> {
            let to = self
                .to
                .iter()
                .find(|(from, _)| *from == server)
                .map_or(server, |(_, to)| *to);
            self.inner.exchange(to, ask).await
        }
    }

    /// Over real sockets and real messages: a root, the servers of `org` and the server of
    /// `example.org` are three mock servers. The cut of `example.org`, with the TTL its
    /// referral carries on the wire (1 s), is remembered and used by the second discovery,
    /// which does not ask the servers of `org`, and after the TTL it is asked again.
    #[tokio::test]
    async fn over_sockets_a_remembered_cut_is_used_until_the_ttl_on_the_wire() {
        use zonewright_mock::dns::{Data, DnsMock, Role};
        const TYPE_A: u16 = 1;
        const TYPE_NS: u16 = 2;
        let root = DnsMock::start(Role::Authoritative).await;
        root.serve_zone(".");
        root.add("org", TYPE_NS, 172_800, Data::name("a.nic.org"));
        root.add("a.nic.org", TYPE_A, 172_800, Data::a([198, 51, 100, 10]));
        let org = DnsMock::start(Role::Authoritative).await;
        org.serve_zone("org");
        org.add("example.org", TYPE_NS, 1, Data::name("ns1.example.org"));
        org.add("ns1.example.org", TYPE_A, 1, Data::a([203, 0, 113, 1]));
        let zone_server = DnsMock::start(Role::Authoritative).await;
        zone_server.serve_zone("example.org");
        zone_server.add(
            "example.org",
            TYPE_SOA,
            300,
            Data::Soa {
                mname: "ns1.example.org".to_owned(),
                rname: "hostmaster.example.org".to_owned(),
                serial: 1,
                refresh: 7200,
                retry: 3600,
                expire: 1_209_600,
                minimum: 300,
            },
        );
        zone_server.add("example.org", TYPE_NS, 300, Data::name("ns1.example.org"));
        zone_server.add("ns1.example.org", TYPE_A, 300, Data::a([203, 0, 113, 1]));
        let inspector = |memory: bool| {
            let mut config = config(&[]);
            config.discovery = NsDiscovery::Iterative(vec![root.addr()]);
            config.query_timeout = Duration::from_secs(2);
            let transport = Redirect {
                inner: crate::inspector::exchange::NetTransport::new(config.query_timeout),
                to: vec![
                    (server("198.51.100.10"), org.addr()),
                    (server("203.0.113.1"), zone_server.addr()),
                ],
            };
            let mut e = Engine::new(config, transport).unwrap();
            if !memory {
                e.cache.cuts = CutMemory::with_limit(0);
            }
            e
        };
        let e = inspector(true);
        let first = e.discovery_of(&name("a.example.org"), None).await.unwrap();
        let second = e.discovery_of(&name("b.example.org"), None).await.unwrap();
        assert_eq!(
            first.servers(),
            [NameServer::new(ns("ns1.example.org."), server(Z1))]
        );
        assert_eq!(second, first);
        assert_eq!(root.log().len(), 2);
        assert_eq!(
            org.log().len(),
            1,
            "the second discovery used the remembered cut"
        );
        tokio::time::sleep(Duration::from_millis(1100)).await;
        let third = e.discovery_of(&name("c.example.org"), None).await.unwrap();
        assert_eq!(third, first);
        assert_eq!(org.log().len(), 2, "after its TTL the cut is learned again");
        // Without the memory: the same results, the servers of `org` asked every time.
        org.clear_log();
        let cold = inspector(false);
        for each in ["a.example.org", "b.example.org"] {
            assert_eq!(cold.discovery_of(&name(each), None).await.unwrap(), first);
        }
        assert_eq!(org.log().len(), 2);
    }

    // -----------------------------------------------------------------------------------------
    // Chains of name servers without glue (shared with the baseline of v0.4.0)

    /// The address of the server at place `i` of a chain.
    fn link(i: usize) -> String {
        format!("203.0.113.{}", 100 + i)
    }

    /// How the last zone of a chain answers.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Last {
        Answers,
        Silent,
    }

    /// `example.org` is served by `ns.z1.net`; the zone `zi.net` is served by `ns.z(i+1).net`,
    /// and `zn.net` by `ns.zn.net`, for which alone `net` gives glue. The address of the
    /// zone's server is `n` lookups away. The server of `zi.net` is at `link(i + 1)` (at
    /// `link(n)` for `zn.net`), and the zone's own server at `link(1)`.
    fn chain(e: &Engine<Fake>, n: usize, last: Last) {
        let none: &[&str] = &[];
        e.transport.reply(
            server(ROOT),
            "example.org",
            RecordType::NS,
            referral_to("org", &[("a.nic.org", &[ORG])]),
        );
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns.z1.net", none)]),
        );
        for i in 1..=n {
            let ns = format!("ns.z{i}.net");
            let zone = format!("z{i}.net");
            e.transport.reply(
                server(ROOT),
                &ns,
                RecordType::A,
                referral_to("net", &[("a.nic.net", &[NET])]),
            );
            let at = link(n);
            if i < n {
                let next = format!("ns.z{}.net", i + 1);
                e.transport.reply(
                    server(NET),
                    &ns,
                    RecordType::A,
                    referral_to(&zone, &[(next.as_str(), none)]),
                );
                e.transport.reply(
                    server(&link(i + 1)),
                    &ns,
                    RecordType::A,
                    address(&ns, RecordType::A, &[link(i).as_str()]),
                );
            } else {
                e.transport.reply(
                    server(NET),
                    &ns,
                    RecordType::A,
                    referral_to(&zone, &[(ns.as_str(), &[at.as_str()])]),
                );
                e.transport.reply(
                    server(&at),
                    &ns,
                    RecordType::A,
                    address(&ns, RecordType::A, &[at.as_str()]),
                );
            }
        }
        if last == Last::Silent {
            let at = link(n);
            for i in [n.saturating_sub(1).max(1), n] {
                e.transport.on(
                    server(&at),
                    &format!("ns.z{i}.net"),
                    RecordType::A,
                    Behavior::Hang,
                );
            }
        }
        e.transport.reply(
            server(&link(1)),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns.z1.net."]),
        );
    }

    /// `example.org` is served by `ns.c1.net`; `ci.net` by `ns.c(i+1).net` and the last by
    /// `ns.c1.net`: a cycle of `n` zones without glue, which can never be resolved.
    fn cycle(e: &Engine<Fake>, n: usize) {
        let none: &[&str] = &[];
        e.transport.reply(
            server(ROOT),
            "example.org",
            RecordType::NS,
            referral_to("org", &[("a.nic.org", &[ORG])]),
        );
        e.transport.reply(
            server(ORG),
            "example.org",
            RecordType::NS,
            referral_to("example.org", &[("ns.c1.net", none)]),
        );
        for i in 1..=n {
            let ns = format!("ns.c{i}.net");
            let next = format!("ns.c{}.net", if i == n { 1 } else { i + 1 });
            e.transport.reply(
                server(ROOT),
                &ns,
                RecordType::A,
                referral_to("net", &[("a.nic.net", &[NET])]),
            );
            e.transport.reply(
                server(NET),
                &ns,
                RecordType::A,
                referral_to(&format!("c{i}.net"), &[(next.as_str(), none)]),
            );
        }
    }

    /// What a discovery of `example.org` gives, how long it takes and how many questions it
    /// asks.
    async fn outcome(e: &Engine<Fake>) -> (String, Duration, usize) {
        let started = Instant::now();
        let result = e.discovery(&zone(), None).await;
        (
            format!("{result:?}"),
            started.elapsed(),
            e.transport.total_calls(),
        )
    }

    /// What 0.4.0 said when the address of the zone's server could not be established, for a
    /// chain or a cycle: measured on 0.4.0 with these scenarios.
    fn failed_at_first(zone: &str, said: &str) -> String {
        format!(
            "Err(NoNameServers {{ zone: DomainName(\"example.org.\"), detail: \"the A address of \
             name server ns.{zone}.net. could not be established from the root: no server of \
             {zone}.net. gave a usable referral or authoritative answer ({said})\", cause: Other, \
             remembered: None, answered_unlike_a_root: false }})"
        )
    }

    /// Chains of one to seven lookups without glue end at the zone's own NS set, cold and with
    /// remembered cuts alike. 0.4.0 gave that for one and two, the delegation's list for three
    /// (the zone's server not asked) and an error from four on.
    #[tokio::test(start_paused = true)]
    async fn chains_of_one_to_seven_lookups_without_glue_reach_the_zones_own_ns_set() {
        let expected = vec![NameServer::new(ns("ns.z1.net."), server(&link(1)))];
        for n in 1..=7 {
            let cold = forgetful(config(&[ROOT]));
            chain(&cold, n, Last::Answers);
            let found = cold.discovery(&zone(), None).await.unwrap();
            assert_eq!(found.servers(), expected, "{n}");
            assert!(!found.from_delegation(), "{n}");
            assert_eq!(cold.transport.total_calls(), 4 + 2 * n, "{n}");
            let warm = engine(&[ROOT]);
            chain(&warm, n, Last::Answers);
            assert_eq!(warm.discovery(&zone(), None).await.unwrap(), found, "{n}");
            warm.cache.clear_lists();
            assert_eq!(warm.discovery(&zone(), None).await.unwrap(), found, "{n}");
        }
    }

    /// A cycle of zones that name each other's servers without glue can never be resolved: the
    /// lookups put off are looked up until a round establishes nothing, and the discovery ends
    /// with the error 0.4.0 gave.
    #[tokio::test(start_paused = true)]
    async fn a_cycle_of_lookups_without_glue_ends_with_the_error_of_0_4_0() {
        for n in 2..=4 {
            let e = engine(&[ROOT]);
            cycle(&e, n);
            let (result, took, calls) = outcome(&e).await;
            assert_eq!(
                result,
                failed_at_first("c1", "none of them has an address that can be asked"),
                "{n}"
            );
            assert_eq!(took, Duration::ZERO);
            assert!(calls <= n + 3, "{n}: {calls}");
        }
    }

    /// The servers of the last zone of a chain are silent. Every chain length ends with the
    /// error 0.4.0 gave for it, after one round of timeouts: a failed lookup is not made again
    /// in the discovery. 0.4.0 took 6 s for one and two lookups (it asked the silent server
    /// twice), 3 s for three, and gave up at once from four on, without reaching the server.
    #[tokio::test(start_paused = true)]
    async fn silent_servers_at_the_end_of_a_chain_are_asked_once() {
        for n in 1..=7 {
            let e = forgetful(config(&[ROOT]));
            chain(&e, n, Last::Silent);
            let (result, took, _) = outcome(&e).await;
            let said = if n == 1 {
                "timeout"
            } else {
                "none of them has an address that can be asked"
            };
            assert_eq!(result, failed_at_first("z1", said), "{n}");
            assert_eq!(took, Duration::from_secs(3), "{n}");
            let at = link(n);
            let silent = e
                .transport
                .calls
                .lock()
                .unwrap()
                .iter()
                .filter(|(to, _)| *to == server(&at))
                .count();
            assert_eq!(silent, 1, "{n}");
        }
    }

    /// An interceptor at the root's address refers `org` to its real NS name without glue, and
    /// makes that name its own server through a `net` of its own: every answer is a plausible
    /// referral, so nothing is tainted. Once the real root answers, with the same name and its
    /// glue, the walk asks the real servers of `org` and returns the real servers of the zone
    /// (M1 of the third review).
    #[tokio::test(start_paused = true)]
    async fn an_interceptor_that_leaves_out_glue_plants_nothing_for_later() {
        const FAKE: &str = "203.0.113.60";
        const EVIL: &str = "203.0.113.66";
        let setup = |e: &Engine<Fake>| {
            in_zone(e);
            soa_path(e, "www.example.org", &negative("example.org", true, true));
            e.transport.reply(
                server(ROOT),
                "www.example.org",
                RecordType::SOA,
                referral_to("org", &[("a.nic.net", &[ORG])]),
            );
            // The interception.
            e.transport.reply(
                server(ROOT),
                "example.org",
                RecordType::NS,
                referral_to("org", &[("a.nic.net", NONE)]),
            );
            e.transport.reply(
                server(ROOT),
                "a.nic.net",
                RecordType::A,
                referral_to("net", &[("ns.fake.net", &[FAKE])]),
            );
            e.transport.reply(
                server(FAKE),
                "a.nic.net",
                RecordType::A,
                address("a.nic.net", RecordType::A, &[EVIL]),
            );
            e.transport.reply(
                server(EVIL),
                "example.org",
                RecordType::NS,
                referral_to("example.org", &[("ns1.example.org", &[EVIL])]),
            );
            e.transport.reply(
                server(ORG),
                "www.example.org",
                RecordType::SOA,
                referral_to(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                ),
            );
            e.transport.reply(
                server(EVIL),
                "www.example.org",
                RecordType::SOA,
                negative("example.org", true, true),
            );
        };
        let expected = [
            NameServer::new(ns("ns1.example.org."), server(Z1)),
            NameServer::new(ns("ns2.example.org."), server(Z2)),
        ];
        let e = engine(&[ROOT]);
        setup(&e);
        // While intercepted the discovery is the interceptor's, as before the memory. Its cut
        // is not even remembered: the server of `org` it came from was looked up, not root glue.
        let _ = e.discovery(&zone(), None).await;
        assert!(!e.cache.cuts.holds("example.org"));
        tokio::time::advance(Duration::from_secs(10)).await;
        e.cache.clear_lists();
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.servers(), expected);
        assert_eq!(asked_about(&e, EVIL, "www.example.org", RecordType::SOA), 0);
        let cold = forgetful(config(&[ROOT]));
        setup(&cold);
        let _ = cold.discovery(&zone(), None).await;
        cold.cache.clear_lists();
        assert_eq!(
            cold.discovery_of(&name("www.example.org"), None)
                .await
                .unwrap(),
            found
        );
    }

    /// The interception of the fourth review: the root's address refers `org` to `a.nic.org`
    /// with its real glue and to `b.nic.net` with no glue (V1) or with the interceptor's own
    /// address (V3); the real `a.nic.org` does not answer while it lasts, so the walk takes
    /// `b.nic.net`, which leads to the interceptor, and its `example.org` is planted. Later the
    /// real root answers, in full or shortened to the glue of `a.nic.org` alone: the planted cut
    /// is never used, since the root of now does not confirm the server it came from, and the
    /// walk returns the real servers of the zone.
    #[tokio::test(start_paused = true)]
    async fn an_interceptor_that_copies_some_real_glue_plants_nothing_for_later() {
        const FAKE: &str = "203.0.113.60";
        const EVIL: &str = "203.0.113.66";
        const B_REAL: &str = "198.51.100.21";
        let expected = [
            NameServer::new(ns("ns1.example.org."), server(Z1)),
            NameServer::new(ns("ns2.example.org."), server(Z2)),
        ];
        for b_glue in [NONE, &[EVIL][..]] {
            for later in [&[B_REAL][..], NONE] {
                let setup = |e: &Engine<Fake>| {
                    in_zone(e);
                    soa_path(e, "www.example.org", &negative("example.org", true, true));
                    e.transport.reply(
                        server(ROOT),
                        "www.example.org",
                        RecordType::SOA,
                        referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.net", later)]),
                    );
                    // The interception.
                    e.transport.reply(
                        server(ROOT),
                        "example.org",
                        RecordType::NS,
                        referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.net", b_glue)]),
                    );
                    e.transport
                        .on(server(ORG), "example.org", RecordType::NS, Behavior::Hang);
                    e.transport.reply(
                        server(ROOT),
                        "b.nic.net",
                        RecordType::A,
                        referral_to("net", &[("ns.fake.net", &[FAKE])]),
                    );
                    e.transport.reply(
                        server(FAKE),
                        "b.nic.net",
                        RecordType::A,
                        address("b.nic.net", RecordType::A, &[EVIL]),
                    );
                    e.transport.reply(
                        server(EVIL),
                        "example.org",
                        RecordType::NS,
                        referral_to("example.org", &[("ns1.example.org", &[EVIL])]),
                    );
                    e.transport.reply(
                        server(EVIL),
                        "www.example.org",
                        RecordType::SOA,
                        negative("example.org", true, true),
                    );
                };
                let what = format!("{b_glue:?} then {later:?}");
                let e = engine(&[ROOT]);
                setup(&e);
                let _ = e.discovery(&zone(), None).await;
                assert!(
                    asked_about(&e, EVIL, "example.org", RecordType::NS) >= 1,
                    "{what}"
                );
                // Planted only when the interceptor's server was root glue (V3).
                assert_eq!(
                    e.cache.cuts.holds("example.org"),
                    !b_glue.is_empty(),
                    "{what}"
                );
                tokio::time::advance(Duration::from_secs(10)).await;
                e.cache.clear_lists();
                let found = e
                    .discovery_of(&name("www.example.org"), None)
                    .await
                    .unwrap();
                assert_eq!(found.servers(), expected, "{what}");
                assert_eq!(
                    asked_about(&e, EVIL, "www.example.org", RecordType::SOA),
                    0,
                    "{what}"
                );
                let cold = forgetful(config(&[ROOT]));
                setup(&cold);
                let _ = cold.discovery(&zone(), None).await;
                cold.cache.clear_lists();
                assert_eq!(
                    cold.discovery_of(&name("www.example.org"), None)
                        .await
                        .unwrap(),
                    found,
                    "{what}"
                );
            }
        }
    }

    /// A real root answer shortened so that it lacks the glue of the server of `org` a cut was
    /// learned from: the cut is not used, the servers of `org` are asked again, and the result
    /// is the right one.
    #[tokio::test(start_paused = true)]
    async fn a_shortened_root_answer_without_the_source_server_leaves_the_cut_unused() {
        const ORG2: &str = "198.51.100.20";
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        let full = referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.org", &[ORG2])]);
        let shortened = referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.org", NONE)]);
        for (i, asked) in names.iter().enumerate() {
            let asked = format!("{asked}");
            let root = if i == 0 {
                full.clone()
            } else {
                shortened.clone()
            };
            e.transport
                .reply(server(ROOT), &asked, RecordType::SOA, root);
            e.transport.reply(
                server(ORG2),
                &asked,
                RecordType::SOA,
                referral_to(
                    "example.org",
                    &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                ),
            );
        }
        // The first discovery learns `example.org` from `b.nic.org`: `a.nic.org` is silent then.
        e.transport.on(
            server(ORG),
            "n0.example.org",
            RecordType::SOA,
            Behavior::Hang,
        );
        let first = e.discovery_of(&names[0], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG2, "n0.example.org", RecordType::SOA), 1);
        assert!(e.cache.cuts.holds("example.org"));
        // The root now gives `b.nic.org` without glue: the cut is not used, `org` is asked.
        let second = e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(second.zone(), first.zone());
        assert_eq!(asked_about(&e, ORG, "n1.example.org", RecordType::SOA), 1);
        // Learned again from `a.nic.org`, which the shortened answer confirms: used from then on.
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG, "n2.example.org", RecordType::SOA), 0);
        assert_eq!(asked_about(&e, ORG2, "n2.example.org", RecordType::SOA), 0);
    }

    // -----------------------------------------------------------------------------------------
    // Which remembered cut is trusted: the glue-chain rule (design section 8.12)

    const FAKE: &str = "203.0.113.60";
    const EVIL: &str = "203.0.113.66";
    const EVIL_S: &str = "203.0.113.67";

    /// X1: `example.org` is learned from the real `a.nic.org` at root glue and is served by
    /// `ns1.provider.net` without glue. While `intercepted`, the root's address answers that
    /// lookup with a `net` of its own, which makes `ns1.provider.net` the interceptor's host,
    /// which refers `sub.example.org` to the interceptor's server.
    fn across_top_level_domains(e: &Engine<Fake>, intercepted: bool) {
        to_example_org_via_provider(e);
        put(
            e,
            NET,
            "ns1.provider.net",
            RecordType::A,
            referral_to("provider.net", &[("ns.provider.net", &[P1])]),
        );
        put(
            e,
            P1,
            "ns1.provider.net",
            RecordType::A,
            address("ns1.provider.net", RecordType::A, &[X1]),
        );
        sub_at(e, X1, S1);
        put(
            e,
            FAKE,
            "ns1.provider.net",
            RecordType::A,
            address("ns1.provider.net", RecordType::A, &[EVIL]),
        );
        sub_at(e, EVIL, EVIL_S);
        let net = if intercepted {
            referral_to("net", &[("a.nic.net", &[FAKE])])
        } else {
            referral_to("net", NET_REFERRAL)
        };
        put(e, ROOT, "ns1.provider.net", RecordType::A, net);
    }

    /// X1: a cut learned from a server whose address went through a lookup is not remembered,
    /// so what an interceptor at the root's address made that lookup return is not used after
    /// it: with the memory as without, the real server of `sub.example.org`.
    #[tokio::test(start_paused = true)]
    async fn a_cut_below_a_looked_up_server_is_not_remembered_across_top_level_domains() {
        let mut after = Vec::new();
        for remembering in [true, false] {
            let e = if remembering {
                engine(&[ROOT])
            } else {
                forgetful(config(&[ROOT]))
            };
            across_top_level_domains(&e, true);
            let during = e
                .discovery_of(&name("x.sub.example.org"), None)
                .await
                .unwrap();
            assert_eq!(during.servers()[0].addr, Some(server(EVIL_S)));
            assert!(!e.cache.cuts.holds("sub.example.org"));
            tokio::time::advance(Duration::from_secs(10)).await;
            across_top_level_domains(&e, false);
            e.cache.clear_lists();
            after.push(
                e.discovery_of(&name("y.sub.example.org"), None)
                    .await
                    .unwrap(),
            );
        }
        assert_eq!(after[0].servers()[0].addr, Some(server(S1)));
        assert_eq!(after[0], after[1]);
    }

    /// X2: the interceptor copies `org`'s names and the real glue of `a.nic.org`, and gives
    /// its own address for `b.nic.org`. `example.org` is learned from the real `a.nic.org` (the
    /// fake `b` refuses that question) and is served by `ns.hoster.org` without glue; its
    /// lookup reaches the fake `b` whenever the rotation asks it first.
    fn within_one_top_level_domain(e: &Engine<Fake>, intercepted: bool) {
        const FAKE_B: &str = "203.0.113.61";
        const ORG_B: &str = "198.51.100.20";
        const H: &str = "203.0.113.70";
        const HOST: &str = "203.0.113.71";
        let b = if intercepted { FAKE_B } else { ORG_B };
        let org = referral_to("org", &[("a.nic.org", &[ORG]), ("b.nic.org", &[b])]);
        for (asked, rtype) in [
            ("x.sub.example.org", RecordType::SOA),
            ("y.sub.example.org", RecordType::SOA),
            ("sub.example.org", RecordType::NS),
            ("ns.hoster.org", RecordType::A),
        ] {
            put(e, ROOT, asked, rtype, org.clone());
            if asked != "ns.hoster.org" {
                for at in [ORG, ORG_B] {
                    put(
                        e,
                        at,
                        asked,
                        rtype,
                        referral_to("example.org", &[("ns.hoster.org", NONE)]),
                    );
                }
                put(e, FAKE_B, asked, rtype, Ok(reply(5, false, Vec::new())));
            }
        }
        for at in [ORG, ORG_B] {
            put(
                e,
                at,
                "ns.hoster.org",
                RecordType::A,
                referral_to("hoster.org", &[("ns.hoster.org", &[H])]),
            );
        }
        put(
            e,
            H,
            "ns.hoster.org",
            RecordType::A,
            address("ns.hoster.org", RecordType::A, &[HOST]),
        );
        sub_at(e, HOST, S1);
        put(
            e,
            FAKE_B,
            "ns.hoster.org",
            RecordType::A,
            address("ns.hoster.org", RecordType::A, &[EVIL]),
        );
        sub_at(e, EVIL, EVIL_S);
    }

    /// X2, over 32 rotations: in every one where the interception planted the interceptor's
    /// server in the discovery it answered, the discovery after it returns the real server.
    #[tokio::test(start_paused = true)]
    async fn a_cut_below_a_looked_up_server_is_not_remembered_within_one_top_level_domain() {
        let mut planted = 0;
        for seed in 0..32u64 {
            fastrand::seed(seed);
            let e = engine(&[ROOT]);
            within_one_top_level_domain(&e, true);
            let during = e
                .discovery_of(&name("x.sub.example.org"), None)
                .await
                .unwrap();
            if during.servers()[0].addr != Some(server(EVIL_S)) {
                continue;
            }
            planted += 1;
            assert!(!e.cache.cuts.holds("sub.example.org"), "{seed}");
            tokio::time::advance(Duration::from_secs(10)).await;
            within_one_top_level_domain(&e, false);
            e.cache.clear_lists();
            let after = e
                .discovery_of(&name("y.sub.example.org"), None)
                .await
                .unwrap();
            assert_eq!(after.servers()[0].addr, Some(server(S1)), "{seed}");
        }
        assert!(planted > 0);
    }

    /// X3: when the glue the root gives for a top-level domain is a root hint address, the walk
    /// asks that address as the top-level server, and an interceptor at the root's address
    /// would answer in its place. Nothing learned through it is remembered.
    #[tokio::test(start_paused = true)]
    async fn a_chain_through_a_root_hint_address_is_not_remembered() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        for asked in &names[..2] {
            // The same server is asked the same question twice: as the root, then as `org`.
            e.transport.on(
                server(ROOT),
                &format!("{asked}"),
                RecordType::SOA,
                Behavior::Seq(vec![
                    referral_to("org", &[("a.nic.org", &[ROOT])]),
                    referral_to(
                        "example.org",
                        &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                    ),
                ]),
            );
        }
        let first = e.discovery_of(&names[0], None).await.unwrap();
        assert_eq!(first.zone(), &zone());
        assert_eq!(e.cache.cuts.len(), 0);
        assert!(e.cache.cuts.audit.lock().unwrap().stored.is_empty());
    }

    /// X4: an honest first discovery learns `example.org`; then the root's address answers
    /// `org` questions as the root and the lookup of `ns1.provider.net` (under `net`) with
    /// REFUSED. A cut below the looked-up server would let the warm discovery skip that
    /// lookup; none is remembered, so it meets the REFUSED as the cold one does.
    #[tokio::test(start_paused = true)]
    async fn a_root_that_answers_one_top_level_domain_unlike_a_root_is_detected_with_the_memory_as_without()
     {
        let mut results = Vec::new();
        for remembering in [true, false] {
            let e = if remembering {
                engine(&[ROOT])
            } else {
                forgetful(config(&[ROOT]))
            };
            across_top_level_domains(&e, false);
            e.discovery_of(&name("x.sub.example.org"), None)
                .await
                .unwrap();
            tokio::time::advance(Duration::from_secs(10)).await;
            put(
                &e,
                ROOT,
                "ns1.provider.net",
                RecordType::A,
                Ok(reply(5, false, Vec::new())),
            );
            e.cache.clear_lists();
            results.push(format!(
                "{:?}",
                e.discovery_of(&name("y.sub.example.org"), None).await
            ));
        }
        assert_eq!(results[0], results[1]);
        assert!(results[0].contains("RootUnreachable"), "{}", results[0]);
        assert!(
            results[0].contains("answered_unlike_a_root: true"),
            "{}",
            results[0]
        );
    }

    /// X5: `example.org` is remembered with its server `ns.old.net`, without glue. The zone
    /// moves to `ns1.example.org` and `ns2.example.org` with glue, and the old host name is
    /// deleted. The lookup of the old name completes without an address, which says the
    /// remembered cut does not help: it is learned again from the parent, and the new servers
    /// are found, as without the memory.
    #[tokio::test(start_paused = true)]
    async fn a_remembered_cut_whose_server_names_no_longer_resolve_is_learned_again() {
        const OLD: &str = "203.0.113.90";
        let mut results = Vec::new();
        for remembering in [true, false] {
            let e = if remembering {
                engine(&[ROOT])
            } else {
                forgetful(config(&[ROOT]))
            };
            for (asked, rtype) in [
                ("n0.example.org", RecordType::SOA),
                ("n1.example.org", RecordType::SOA),
                ("example.org", RecordType::NS),
            ] {
                root_refers_to_org(&e, asked, rtype);
                put(
                    &e,
                    ORG,
                    asked,
                    rtype,
                    referral_to("example.org", &[("ns.old.net", NONE)]),
                );
                put(&e, OLD, asked, rtype, negative("example.org", false, true));
            }
            put(
                &e,
                OLD,
                "example.org",
                RecordType::NS,
                ns_set("example.org", &["ns.old.net."]),
            );
            put(
                &e,
                ROOT,
                "ns.old.net",
                RecordType::A,
                referral_to("net", NET_REFERRAL),
            );
            put(
                &e,
                NET,
                "ns.old.net",
                RecordType::A,
                referral_to("old.net", &[("ns.old.net", &[OLD])]),
            );
            put(
                &e,
                OLD,
                "ns.old.net",
                RecordType::A,
                address("ns.old.net", RecordType::A, &[OLD]),
            );
            e.discovery_of(&name("n0.example.org"), None).await.unwrap();
            // The move.
            tokio::time::advance(Duration::from_secs(10)).await;
            for (asked, rtype) in [
                ("n1.example.org", RecordType::SOA),
                ("example.org", RecordType::NS),
            ] {
                put(
                    &e,
                    ORG,
                    asked,
                    rtype,
                    referral_to(
                        "example.org",
                        &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                    ),
                );
                for z in [Z1, Z2] {
                    put(&e, z, asked, rtype, negative("example.org", false, true));
                }
            }
            for z in [Z1, Z2] {
                put(
                    &e,
                    z,
                    "example.org",
                    RecordType::NS,
                    ns_set("example.org", &["ns1.example.org.", "ns2.example.org."]),
                );
                put(
                    &e,
                    z,
                    "ns1.example.org",
                    RecordType::A,
                    address("ns1.example.org", RecordType::A, &[Z1]),
                );
                put(
                    &e,
                    z,
                    "ns2.example.org",
                    RecordType::A,
                    address("ns2.example.org", RecordType::A, &[Z2]),
                );
            }
            for (at, owner) in [(NET, "net"), (OLD, "old.net")] {
                let mut gone = reply(3, true, Vec::new());
                gone.soa.push(crate::inspector::testing::wire(owner));
                put(&e, at, "ns.old.net", RecordType::A, Ok(gone));
            }
            e.cache.clear_lists();
            results.push(e.discovery_of(&name("n1.example.org"), None).await.unwrap());
        }
        assert_eq!(results[0], results[1]);
        assert_eq!(
            results[0].servers(),
            [
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::new(ns("ns2.example.org."), server(Z2)),
            ]
        );
    }

    /// N5, X12: the root of a later discovery names other servers for `org`, but still gives
    /// the address the cut was learned through as glue: the cut is used. Nothing else of the
    /// two root referrals is compared.
    #[tokio::test(start_paused = true)]
    async fn a_cut_is_admitted_when_the_root_gives_its_source_address_as_glue_whatever_else_differs()
     {
        const ORG2: &str = "198.51.100.20";
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        assert_eq!(e.cache.cuts.source_of("example.org"), Some(org_source()));
        e.transport.reply(
            server(ROOT),
            "n1.example.org",
            RecordType::SOA,
            referral_to("org", &[("x.nic.org", &[ORG2]), ("y.nic.org", &[ORG])]),
        );
        e.discovery_of(&names[1], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG, "n1.example.org", RecordType::SOA), 0);
        assert_eq!(asked_about(&e, ORG2, "n1.example.org", RecordType::SOA), 0);
        // Without the address, the cut is not used, whatever else is the same.
        e.transport.reply(
            server(ROOT),
            "n2.example.org",
            RecordType::SOA,
            referral_to("org", &[("a.nic.org", &[ORG2])]),
        );
        e.transport.reply(
            server(ORG2),
            "n2.example.org",
            RecordType::SOA,
            referral_to(
                "example.org",
                &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
            ),
        );
        e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(asked_about(&e, ORG2, "n2.example.org", RecordType::SOA), 1);
    }

    /// S1, X13: after an answer unlike a root's, the discovery takes out every remembered cut
    /// under the top-level domains its root gave it, whoever stored them, and leaves the cuts
    /// under other top-level domains.
    #[tokio::test(start_paused = true)]
    async fn the_wipe_after_an_unlike_answer_goes_by_top_level_domain() {
        let e = engine(&[ROOT]);
        stale_lookup(&e);
        e.discovery(&name("provider.net"), None).await.unwrap();
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        assert!(e.cache.cuts.holds("provider.net"));
        assert!(e.cache.cuts.holds("example.org"));
        // `other.org`, served by `ns1.other.com` without glue; the root answers the lookup
        // under `com` with REFUSED.
        root_refers_to_org(&e, "other.org", RecordType::NS);
        put(
            &e,
            ORG,
            "other.org",
            RecordType::NS,
            referral_to("other.org", &[("ns1.other.com", NONE)]),
        );
        put(
            &e,
            ROOT,
            "ns1.other.com",
            RecordType::A,
            Ok(reply(5, false, Vec::new())),
        );
        let result = e.discovery(&name("other.org"), None).await;
        assert!(result.is_err(), "{result:?}");
        assert!(!e.cache.cuts.holds("example.org"));
        assert!(!e.cache.cuts.holds("other.org"));
        assert!(e.cache.cuts.holds("provider.net"));
    }

    /// X11: an interceptor at the root's address gives `org` at an address of its own, and the
    /// discovery it answers stores its `example.org` in place of the real one. A clean
    /// discovery after it passes over that cut (its source is not glue of the real root), asks
    /// the real servers of `org` and stores the real cut again.
    #[tokio::test(start_paused = true)]
    async fn a_planted_cut_that_replaced_a_genuine_one_is_passed_over_and_learned_again() {
        const FAKE_ORG: &str = "203.0.113.62";
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        e.discovery_of(&names[0], None).await.unwrap();
        assert_eq!(e.cache.cuts.source_of("example.org"), Some(org_source()));
        // The interception.
        e.transport.reply(
            server(ROOT),
            "n1.example.org",
            RecordType::SOA,
            referral_to("org", &[("a.nic.org", &[FAKE_ORG])]),
        );
        e.transport.reply(
            server(FAKE_ORG),
            "n1.example.org",
            RecordType::SOA,
            referral_to("example.org", &[("ns1.example.org", &[EVIL])]),
        );
        e.transport.reply(
            server(EVIL),
            "n1.example.org",
            RecordType::SOA,
            negative("example.org", false, true),
        );
        e.cache.clear_lists();
        let _ = e.discovery_of(&names[1], None).await;
        assert_eq!(
            e.cache.cuts.source_of("example.org"),
            Some(FAKE_ORG.parse().unwrap())
        );
        tokio::time::advance(Duration::from_secs(10)).await;
        e.cache.clear_lists();
        let found = e.discovery_of(&names[2], None).await.unwrap();
        assert_eq!(
            found.servers(),
            [
                NameServer::new(ns("ns1.example.org."), server(Z1)),
                NameServer::new(ns("ns2.example.org."), server(Z2)),
            ]
        );
        assert_eq!(asked_about(&e, ORG, "n2.example.org", RecordType::SOA), 1);
        assert_eq!(e.cache.cuts.source_of("example.org"), Some(org_source()));
    }

    /// I5, the stated residual: an interceptor at the address of a server of `org` (A3), which
    /// the real root gives as glue, refers `example.org` to its own server. What it said is used
    /// by later discoveries after it is gone, and no longer than `ns_cache_ttl` after it was
    /// said; from then on the result is the one without the memory.
    #[tokio::test(start_paused = true)]
    async fn what_an_interceptor_of_top_level_addresses_said_ends_with_ns_cache_ttl() {
        let e = engine(&[ROOT]);
        let names = twenty(&e);
        let captured = |e: &Engine<Fake>, asked: &str| {
            e.transport.reply(
                server(ORG),
                asked,
                RecordType::SOA,
                referral_to("example.org", &[("ns1.example.org", &[EVIL])]),
            );
        };
        for asked in &names {
            e.transport.reply(
                server(EVIL),
                &format!("{asked}"),
                RecordType::SOA,
                negative("example.org", false, true),
            );
        }
        e.transport.reply(
            server(EVIL),
            "example.org",
            RecordType::NS,
            ns_set("example.org", &["ns1.example.org."]),
        );
        e.transport.reply(
            server(EVIL),
            "ns1.example.org",
            RecordType::A,
            address("ns1.example.org", RecordType::A, &[EVIL]),
        );
        captured(&e, "n0.example.org");
        let evil = vec![NameServer::new(ns("ns1.example.org."), server(EVIL))];
        assert_eq!(
            e.discovery_of(&names[0], None).await.unwrap().servers(),
            evil
        );
        // The interceptor is gone at 10 s; within `ns_cache_ttl` its cut is still used.
        tokio::time::advance(Duration::from_secs(10)).await;
        e.cache.clear_lists();
        assert_eq!(
            e.discovery_of(&names[1], None).await.unwrap().servers(),
            evil
        );
        // From `ns_cache_ttl` after it was said on, the result is the cold one.
        tokio::time::advance(Duration::from_secs(290)).await;
        e.cache.clear_lists();
        let found = e.discovery_of(&names[2], None).await.unwrap();
        let cold = forgetful(config(&[ROOT]));
        twenty(&cold);
        assert_eq!(cold.discovery_of(&names[2], None).await.unwrap(), found);
    }

    /// The four shapes of the design's measurement: twenty names through `discover_zone_of`,
    /// cold and warm.
    fn shape(e: &Engine<Fake>, shape: usize) -> Vec<DomainName> {
        const S3: &str = "203.0.113.3";
        let hosted = shape == 3 || shape == 4;
        let deep = shape == 2 || shape == 4;
        let mut names = Vec::new();
        for i in 0..20 {
            let asked = if deep {
                format!("n{i}.sub.example.org")
            } else {
                format!("n{i}.example.org")
            };
            root_refers_to_org(e, &asked, RecordType::SOA);
            let parent_servers: Vec<&str> = if hosted { vec![X1] } else { vec![Z1, Z2] };
            if hosted {
                put(
                    e,
                    ORG,
                    &asked,
                    RecordType::SOA,
                    referral_to("example.org", &[("ns1.provider.net", NONE)]),
                );
            } else {
                put(
                    e,
                    ORG,
                    &asked,
                    RecordType::SOA,
                    referral_to(
                        "example.org",
                        &[("ns1.example.org", &[Z1]), ("ns2.example.org", &[Z2])],
                    ),
                );
            }
            for z in &parent_servers {
                if deep {
                    put(
                        e,
                        z,
                        &asked,
                        RecordType::SOA,
                        referral_to("sub.example.org", &[("ns.sub.example.org", &[S3])]),
                    );
                } else {
                    put(
                        e,
                        z,
                        &asked,
                        RecordType::SOA,
                        negative("example.org", false, true),
                    );
                }
            }
            if deep {
                put(
                    e,
                    S3,
                    &asked,
                    RecordType::SOA,
                    negative("sub.example.org", false, true),
                );
            }
            names.push(name(&asked));
        }
        if hosted {
            put(
                e,
                ROOT,
                "ns1.provider.net",
                RecordType::A,
                referral_to("net", NET_REFERRAL),
            );
            put(
                e,
                NET,
                "ns1.provider.net",
                RecordType::A,
                referral_to("provider.net", &[("ns.provider.net", &[P1])]),
            );
            put(
                e,
                P1,
                "ns1.provider.net",
                RecordType::A,
                address("ns1.provider.net", RecordType::A, &[X1]),
            );
            put(
                e,
                X1,
                "example.org",
                RecordType::NS,
                ns_set("example.org", &["ns1.provider.net."]),
            );
        } else {
            in_zone(e);
        }
        if deep {
            put(
                e,
                S3,
                "sub.example.org",
                RecordType::NS,
                ns_set("sub.example.org", &["ns.sub.example.org."]),
            );
            put(
                e,
                S3,
                "ns.sub.example.org",
                RecordType::A,
                address("ns.sub.example.org", RecordType::A, &[S3]),
            );
        }
        names
    }

    /// The question counts of the design's four shapes, cold and warm: a zone under `org` with
    /// glue; a sub-zone of it with glue; a zone served by a name server without glue under
    /// `net`; a sub-zone of that one. The last is where cuts below a looked-up server are not
    /// remembered.
    #[tokio::test(start_paused = true)]
    async fn twenty_names_in_the_four_shapes_ask_what_the_design_measured() {
        let mut measured = Vec::new();
        for kind in 1..=4 {
            let mut totals = Vec::new();
            for remembering in [false, true] {
                let e = if remembering {
                    engine(&[ROOT])
                } else {
                    forgetful(config(&[ROOT]))
                };
                let names = shape(&e, kind);
                let mut results = Vec::new();
                for asked in &names {
                    results.push(e.discovery_of(asked, None).await.unwrap());
                }
                totals.push((e.transport.total_calls(), results));
            }
            assert_eq!(totals[0].1, totals[1].1, "shape {kind}");
            measured.push((totals[0].0, totals[1].0));
        }
        assert_eq!(measured, [(63, 44), (82, 44), (121, 83), (142, 104)]);
    }

    /// The measurements behind the life of a cut (decision 135): questions sent without the
    /// memory and with it, with the default `ns_cache_ttl` (300 s), for a burst of twenty
    /// names; the crate's own wait on a zone for 5 minutes at the default pause (5 s) and at
    /// 10, 15, 30 and 60 s; an application that polls `discover_zone_of` of one name at those
    /// pauses for 5 minutes, and one that asks a new name of the zone at each poll; and five
    /// names of one zone checked once a minute for 10 minutes.
    /// The table of [`the_life_of_a_cut_is_set_by_what_it_saves`] with a life of 30 s:
    /// questions without the memory, then with it. With 60 s only the rows of a new name
    /// differ: 134, 74, 54 and 34 with the memory at 5, 10, 15 and 30 s.
    const LIFE_MEASURED: &[&str] = &[
        "burst of 20 names: 63 / 44",
        "wait, every 5 s: 127 / 127",
        "zone of one name, every 5 s: 12 / 12",
        "a new name, every 5 s: 189 / 139",
        "wait, every 10 s: 67 / 67",
        "zone of one name, every 10 s: 12 / 12",
        "a new name, every 10 s: 99 / 79",
        "wait, every 15 s: 47 / 47",
        "zone of one name, every 15 s: 12 / 12",
        "a new name, every 15 s: 69 / 59",
        "wait, every 30 s: 27 / 27",
        "zone of one name, every 30 s: 12 / 12",
        "a new name, every 30 s: 39 / 39",
        "wait, every 60 s: 17 / 17",
        "zone of one name, every 60 s: 12 / 12",
        "a new name, every 60 s: 24 / 24",
        "5 names, once a minute, 10 min: 54 / 42",
    ];

    #[tokio::test(start_paused = true)]
    async fn the_life_of_a_cut_is_set_by_what_it_saves() {
        use crate::inspector::wait::WaitOptions;
        use crate::inspector::{Condition, Expectation, Question};
        const FIVE_MINUTES: u64 = 300;
        let names_of = |e: &Engine<Fake>, count: usize| -> Vec<DomainName> {
            in_zone(e);
            (0..count)
                .map(|i| {
                    let asked = format!("n{i}.example.org");
                    soa_path(e, &asked, &negative("example.org", false, true));
                    e.transport
                        .reply(server(Z1), &asked, RecordType::TXT, nodata());
                    e.transport
                        .reply(server(Z2), &asked, RecordType::TXT, nodata());
                    name(&asked)
                })
                .collect()
        };
        let both = |e: &Engine<Fake>| e.transport.total_calls();
        let mut measured: Vec<(String, usize, usize)> = Vec::new();
        let mut row = |what: String, cold: usize, warm: usize| measured.push((what, cold, warm));
        let engines = || {
            (
                forgetful(config(&[ROOT])),
                Engine::new(config(&[ROOT]), Fake::default()).unwrap(),
            )
        };
        // A burst of twenty names.
        let (cold, warm) = engines();
        let mut counts = Vec::new();
        for e in [&cold, &warm] {
            for asked in names_of(e, 20) {
                e.discovery_of(&asked, None).await.unwrap();
            }
            counts.push(both(e));
        }
        row("burst of 20 names".to_owned(), counts[0], counts[1]);
        for pause in [5, 10, 15, 30, 60] {
            // The crate's wait on the zone: one discovery, then rounds at the servers.
            let (cold, warm) = engines();
            let mut counts = Vec::new();
            for e in [&cold, &warm] {
                let names = names_of(e, 1);
                let expectations = [Expectation::new(
                    Question::new(names[0].clone(), RecordType::TXT),
                    Condition::Present(vec![RecordData::parse(RecordType::TXT, "\"v\"").unwrap()]),
                )];
                let mut options = WaitOptions::new(Duration::from_secs(FIVE_MINUTES));
                options.interval = Duration::from_secs(pause);
                options.jitter_percent = 0;
                e.wait(&zone(), &expectations, &options).await.unwrap_err();
                counts.push(both(e));
            }
            row(format!("wait, every {pause} s"), counts[0], counts[1]);
            // An application that polls the zone of one name.
            let (cold, warm) = engines();
            let mut counts = Vec::new();
            for e in [&cold, &warm] {
                let names = names_of(e, 1);
                for _ in 0..=FIVE_MINUTES / pause {
                    e.discovery_of(&names[0], None).await.unwrap();
                    tokio::time::advance(Duration::from_secs(pause)).await;
                }
                counts.push(both(e));
            }
            row(
                format!("zone of one name, every {pause} s"),
                counts[0],
                counts[1],
            );
            // An application that asks a new name of the zone at each poll.
            let (cold, warm) = engines();
            let mut counts = Vec::new();
            for e in [&cold, &warm] {
                let polls = usize::try_from(FIVE_MINUTES / pause).unwrap() + 1;
                for asked in names_of(e, polls) {
                    e.discovery_of(&asked, None).await.unwrap();
                    tokio::time::advance(Duration::from_secs(pause)).await;
                }
                counts.push(both(e));
            }
            row(format!("a new name, every {pause} s"), counts[0], counts[1]);
        }
        // Five names of one zone, once a minute for 10 minutes.
        let (cold, warm) = engines();
        let mut counts = Vec::new();
        for e in [&cold, &warm] {
            let names = names_of(e, 5);
            for _ in 0..=10 {
                for asked in &names {
                    e.discovery_of(asked, None).await.unwrap();
                }
                tokio::time::advance(Duration::from_secs(60)).await;
            }
            counts.push(both(e));
        }
        row(
            "5 names, once a minute, 10 min".to_owned(),
            counts[0],
            counts[1],
        );
        let table: Vec<String> = measured
            .iter()
            .map(|(what, cold, warm)| format!("{what}: {cold} / {warm}"))
            .collect();
        assert_eq!(
            table,
            LIFE_MEASURED,
            "measured with a life of {:?}",
            super::super::cuts::MAX_CUT_LIFE
        );
    }

    /// Twenty names of one zone (the first shape) asked one every `pause`, cold and warm: a
    /// burst keeps the whole saving, and since a cut lives 30 s from its arrival whatever
    /// `ns_cache_ttl` allows and use does not renew it, checks 10 s apart save one question in
    /// two of three, and checks 30 s or more apart save nothing.
    #[tokio::test(start_paused = true)]
    async fn twenty_names_spread_over_time_save_within_the_life_of_a_cut() {
        let mut measured = Vec::new();
        for pause in [0, 1, 10, 15, 29, 30, 60] {
            let mut totals = Vec::new();
            for remembering in [false, true] {
                let mut long = config(&[ROOT]);
                long.ns_cache_ttl = Duration::from_secs(3600);
                let e = if remembering {
                    Engine::new(long, Fake::default()).unwrap()
                } else {
                    forgetful(long)
                };
                let names = shape(&e, 1);
                for asked in &names {
                    e.discovery_of(asked, None).await.unwrap();
                    tokio::time::advance(Duration::from_secs(pause)).await;
                }
                totals.push(e.transport.total_calls());
            }
            measured.push((pause, totals[0], totals[1]));
        }
        assert_eq!(
            measured,
            [
                (0, 63, 44),
                (1, 63, 44),
                (10, 63, 50),
                (15, 63, 53),
                (29, 63, 53),
                (30, 63, 63),
                (60, 63, 63),
            ]
        );
    }
}
