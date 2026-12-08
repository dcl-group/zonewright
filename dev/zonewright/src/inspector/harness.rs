//! The harness of the cut memory (design section 8.12, "How it is checked"): generated worlds
//! of zones, adversary schedules over them, and a warm engine (with the memory) run against a
//! cold one (without it) after every step, checked against the invariants I1 to I6.
//!
//! The default run takes [`DEFAULT_SCHEDULES`] seeds, each under [`ROTATIONS`] seeds of the
//! servers' rotation; the environment variable `ZONEWRIGHT_HARNESS_SEEDS`, read by these tests
//! alone, sets another number of seeds.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

use super::cuts::CutMemory;
use super::testing::{Capture, RootLie, World, WorldNet, Zone};
use super::{DiscoveryFailure, Engine, InspectorConfig, InspectorError, NsDiscovery};
use crate::name::DomainName;

/// Seeds in the default run.
const DEFAULT_SCHEDULES: u64 = 500;
/// Rotation seeds per schedule.
const ROTATIONS: u64 = 2;
/// `ns_cache_ttl` of the engines.
const L: Duration = Duration::from_secs(300);
/// The longest a remembered cut is used: the smaller of `L` and
/// [`MAX_CUT_LIFE`](super::cuts::MAX_CUT_LIFE). The bounds checked are counted in it.
const LIFE: Duration = super::cuts::MAX_CUT_LIFE;

/// What a schedule does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// No adversary, no change, no loss.
    Honest,
    /// No adversary; delegations change.
    Changing,
    /// A1: the root's addresses are captured for a while.
    Root,
    /// A2: every address is captured for a while.
    All,
    /// A3: some addresses below the root are captured for a while.
    Below,
    /// A6: a lossy network, answers without glue.
    Flaky,
    /// No adversary, no change; some servers never answer.
    Silent,
}

/// One version of the delegation of a cut: its NS names and glue, from when to when.
#[derive(Clone, Debug)]
struct Version {
    cut: Vec<u8>,
    names: BTreeSet<Vec<u8>>,
    glue: BTreeSet<(Vec<u8>, IpAddr)>,
    from: Instant,
    to: Option<Instant>,
}

/// A generated world and what the driver needs to know about it.
struct Built {
    world: World,
    /// The zones a discovery may be asked for.
    zones: Vec<String>,
    /// The delegations that may change, by the cut's name.
    changeable: Vec<String>,
    /// The zones whose servers can all be found, so that, in an honest world without silent
    /// servers, a discovery gives the zone's own NS set.
    resolvable: Vec<String>,
    /// The zones whose servers are found without lookups that the nesting limit puts off, so
    /// that a discovery asks no silent server the same question twice.
    simple: Vec<String>,
    next: u8,
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([203, 0, 113, last])
}

impl Built {
    fn address(&mut self) -> IpAddr {
        self.next += 1;
        ip(self.next)
    }

    fn serve(&mut self, at: IpAddr, apex: &str) {
        match self.world.serves.iter_mut().find(|(held, _)| *held == at) {
            Some((_, apexes)) => apexes.push(apex.to_owned()),
            None => self.world.serves.push((at, vec![apex.to_owned()])),
        }
    }

    fn zone(&mut self, apex: &str) -> &mut Zone {
        if self.world.zone_mut(apex).is_none() {
            self.world.zones.push(Zone {
                apex: apex.to_owned(),
                ..Zone::default()
            });
        }
        self.world.zone_mut(apex).unwrap()
    }

    /// Adds the delegation of `child` to its parent zone.
    fn delegate(&mut self, parent: &str, child: &str, servers: Vec<(String, Vec<IpAddr>)>) {
        self.zone(parent)
            .delegations
            .push((child.to_owned(), servers));
    }

    /// A zone at `apex` under `parent`, served by `count` new servers in the zone with glue.
    fn in_zone(&mut self, parent: &str, apex: &str, count: usize) -> Vec<IpAddr> {
        let mut servers = Vec::new();
        let mut at = Vec::new();
        for i in 1..=count {
            let address = self.address();
            let ns = format!("ns{i}.{apex}");
            self.zone(apex).ns.push(ns.clone());
            self.zone(apex).hosts.push((ns.clone(), address));
            self.serve(address, apex);
            servers.push((ns, vec![address]));
            at.push(address);
        }
        self.delegate(parent, apex, servers);
        at
    }
}

/// A world from `rng`: one or two root hints; `org`, `net` and `com` with one or two servers
/// (one of them sometimes at a root hint address); two providers; three to six zones, each
/// served in the zone with glue, by a provider's host without glue (under another top-level
/// domain or the same one), through a CNAME at the NS name, through a chain of one to seven
/// zones without glue, or through a cycle that cannot be resolved; sub-zones with and without
/// glue.
fn generate(rng: &mut fastrand::Rng) -> Built {
    let mut built = Built {
        world: World {
            ttl: 86_400,
            ..World::default()
        },
        zones: Vec::new(),
        changeable: Vec::new(),
        resolvable: Vec::new(),
        simple: Vec::new(),
        next: 0,
    };
    // Sometimes the first server of `org` is at the first root hint (X3); then there are two
    // hints, so that a root answer can come from the other one.
    let tld_at_hint = rng.u8(0..3) == 0;
    let hint_count = if tld_at_hint { 2 } else { rng.u8(1..=2) };
    let hints: Vec<IpAddr> = (1..=hint_count)
        .map(|i| IpAddr::from([198, 51, 100, i]))
        .collect();
    for hint in &hints {
        built.serve(*hint, ".");
    }
    built.world.hints = hints.clone();
    built.zone(".");
    let tlds = ["org", "net", "com"];
    for (i, tld) in tlds.iter().enumerate() {
        let mut servers = Vec::new();
        let tld_servers = if rng.u8(0..4) == 0 { 1 } else { 2 };
        for j in 0..tld_servers {
            let at = if i == 0 && j == 0 && tld_at_hint {
                hints[0]
            } else {
                IpAddr::from([198, 51, 100, 10 + u8::try_from(i).unwrap() * 2 + j])
            };
            let ns = format!("{}.nic.{tld}", ["a", "b"][usize::from(j)]);
            built.zone(tld).ns.push(ns.clone());
            built.zone(tld).hosts.push((ns.clone(), at));
            built.serve(at, tld);
            servers.push((ns, vec![at]));
        }
        built.delegate(".", tld, servers);
    }
    // Two providers, with hosts that serve other zones.
    let providers: Vec<String> = (0..2)
        .map(|j| format!("p{j}.{}", tlds[rng.usize(..3)]))
        .collect();
    for provider in &providers {
        let tld = provider.rsplit('.').next().unwrap().to_owned();
        built.in_zone(&tld, provider, 1);
        built.changeable.push(provider.clone());
    }
    let count = rng.usize(3..=6);
    for z in 0..count {
        let tld = tlds[rng.usize(..3)];
        let apex = format!("z{z}.{tld}");
        let kind = rng.u8(0..5);
        let mut resolvable = true;
        let mut simple = true;
        let servers: Vec<IpAddr> = match kind {
            // Served by a provider's host, without glue.
            1 | 2 => {
                let provider = providers[rng.usize(..2)].clone();
                let address = built.address();
                let host = format!("h{z}.{provider}");
                built.zone(&provider).hosts.push((host.clone(), address));
                let ns = if kind == 2 {
                    // Through a CNAME at the NS name.
                    let alias = format!("alias{z}.{provider}");
                    built.zone(&provider).cnames.push((alias.clone(), host));
                    alias
                } else {
                    host
                };
                built.zone(&apex).ns.push(ns.clone());
                built.serve(address, &apex);
                built.delegate(tld, &apex, vec![(ns, Vec::new())]);
                vec![address]
            }
            // Through a chain of zones without glue.
            3 => {
                let n = rng.usize(1..=7);
                simple = n < 3;
                let links: Vec<IpAddr> = (0..=n).map(|_| built.address()).collect();
                let chain_tld = tlds[rng.usize(..3)];
                let link = |i: usize| format!("ns.c{z}x{i}.{chain_tld}");
                built.zone(&apex).ns.push(link(1));
                built.serve(links[1], &apex);
                built.delegate(tld, &apex, vec![(link(1), Vec::new())]);
                for i in 1..=n {
                    let zone = format!("c{z}x{i}.{chain_tld}");
                    let (server, glue) = if i < n {
                        (link(i + 1), Vec::new())
                    } else {
                        (link(n), vec![links[n]])
                    };
                    built.zone(&zone).ns.push(server.clone());
                    built.zone(&zone).hosts.push((link(i), links[i]));
                    let at = if i < n { links[i + 1] } else { links[n] };
                    built.serve(at, &zone);
                    built.delegate(chain_tld, &zone, vec![(server, glue)]);
                }
                vec![links[1]]
            }
            // A cycle that cannot be resolved.
            4 if rng.bool() => {
                resolvable = false;
                let a = format!("ya{z}.{tld}");
                let b = format!("yb{z}.{tld}");
                let address = built.address();
                built.zone(&apex).ns.push(format!("ns.{a}"));
                built.serve(address, &apex);
                built.delegate(tld, &apex, vec![(format!("ns.{a}"), Vec::new())]);
                built.zone(&a).ns.push(format!("ns.{b}"));
                built.zone(&a).hosts.push((format!("ns.{a}"), address));
                built.delegate(tld, &a, vec![(format!("ns.{b}"), Vec::new())]);
                built.zone(&b).ns.push(format!("ns.{a}"));
                built.delegate(tld, &b, vec![(format!("ns.{a}"), Vec::new())]);
                vec![address]
            }
            // In the zone, with glue.
            _ => {
                let servers = rng.usize(1..=2);
                built.in_zone(tld, &apex, servers)
            }
        };
        let _ = servers;
        built.zones.push(apex.clone());
        built.changeable.push(apex.clone());
        let mark = |built: &mut Built, zone: &str| {
            if resolvable {
                built.resolvable.push(zone.to_owned());
            }
            if simple {
                built.simple.push(zone.to_owned());
            }
        };
        mark(&mut built, &apex);
        // A sub-zone, with glue or through a provider's host without it.
        if rng.bool() {
            let sub = format!("sub.{apex}");
            if rng.bool() {
                built.in_zone(&apex, &sub, 1);
            } else {
                let provider = providers[rng.usize(..2)].clone();
                let address = built.address();
                let host = format!("hs{z}.{provider}");
                built.zone(&provider).hosts.push((host.clone(), address));
                built.zone(&sub).ns.push(host.clone());
                built.serve(address, &sub);
                built.delegate(&apex, &sub, vec![(host, Vec::new())]);
            }
            built.zones.push(sub.clone());
            mark(&mut built, &sub);
            built.changeable.push(sub);
        }
    }
    built
}

/// Every delegation of the world now, as versions starting `at`.
fn versions(world: &World, at: Instant) -> Vec<Version> {
    let mut all = Vec::new();
    for zone in &world.zones {
        for (cut, servers) in &zone.delegations {
            all.push(version(cut, servers, at));
        }
    }
    all
}

fn version(cut: &str, servers: &[(String, Vec<IpAddr>)], at: Instant) -> Version {
    Version {
        cut: super::testing::wire(cut),
        names: servers
            .iter()
            .map(|(ns, _)| super::testing::wire(ns))
            .collect(),
        glue: servers
            .iter()
            .flat_map(|(ns, glue)| glue.iter().map(|ip| (super::testing::wire(ns), *ip)))
            .collect(),
        from: at,
        to: None,
    }
}

/// Moves `child` to a new server in the zone, with glue. The old servers keep serving it, or,
/// with `delete`, go silent and their names are deleted, when they served nothing else.
fn redelegate(
    built: &mut Built,
    child: &str,
    history: &mut Vec<Version>,
    at: Instant,
    delete: bool,
) {
    let Some(parent) = built
        .world
        .zones
        .iter()
        .find(|zone| zone.delegations.iter().any(|(cut, _)| cut == child))
        .map(|zone| zone.apex.clone())
    else {
        return;
    };
    let old_names: Vec<String> = built
        .world
        .zones
        .iter()
        .flat_map(|zone| zone.delegations.iter())
        .filter(|(cut, _)| cut == child)
        .flat_map(|(_, servers)| servers.iter().map(|(ns, _)| ns.clone()))
        .collect();
    let old_addresses: Vec<IpAddr> = built
        .world
        .serves
        .iter()
        .filter(|(_, apexes)| apexes.iter().any(|apex| apex == child))
        .map(|(ip, _)| *ip)
        .collect();
    let alone = built
        .world
        .serves
        .iter()
        .filter(|(ip, _)| old_addresses.contains(ip))
        .all(|(_, apexes)| apexes.len() == 1);
    if delete && alone {
        for zone in &mut built.world.zones {
            zone.hosts.retain(|(owner, _)| !old_names.contains(owner));
            zone.cnames.retain(|(owner, _)| !old_names.contains(owner));
        }
        built
            .world
            .serves
            .retain(|(ip, _)| !old_addresses.contains(ip));
        built.world.silent.extend(old_addresses);
    }
    let address = built.address();
    let ns = format!("ns{}.{child}", built.next);
    let servers = vec![(ns.clone(), vec![address])];
    if let Some(zone) = built.world.zone_mut(&parent) {
        for (cut, held) in &mut zone.delegations {
            if cut == child {
                *held = servers.clone();
            }
        }
    }
    let zone = built.zone(child);
    zone.ns = vec![ns.clone()];
    zone.hosts.push((ns, address));
    built.serve(address, child);
    let wire = super::testing::wire(child);
    for old in history.iter_mut() {
        if old.cut == wire && old.to.is_none() {
            old.to = Some(at);
        }
    }
    history.push(version(child, &servers, at));
}

/// What one discovery gave: the result as text, the questions with their capture flags, and
/// the cuts the memory gave out.
struct Run {
    result: String,
    cause: Option<DiscoveryFailure>,
    asked: Vec<(SocketAddr, super::exchange::Ask, bool)>,
    recalled: Vec<(Vec<u8>, super::cuts::Delegation, Instant, Instant)>,
    /// The basis of each cut in `recalled`.
    bases: Vec<Instant>,
}

impl Run {
    fn clean(&self) -> bool {
        self.asked.iter().all(|(_, _, captured)| !captured)
    }

    /// Ran out of its questions or its time.
    fn exhausted(&self) -> bool {
        self.result.contains("needs more than")
            || matches!(self.cause, Some(DiscoveryFailure::TimedOut))
    }

    /// The top-level domains asked about at the root hints.
    fn root_tlds(&self, hints: &[IpAddr]) -> BTreeSet<String> {
        self.asked
            .iter()
            .filter(|(server, _, _)| hints.contains(&server.ip()))
            .map(|(_, ask, _)| {
                let name = text_of(&ask.name);
                name.rsplit('.').next().unwrap_or_default().to_owned()
            })
            .collect()
    }
}

/// The text of a wire name without its final dot.
fn text_of(wire: &[u8]) -> String {
    let text = crate::name::TargetName::from_wire(wire)
        .map(|name| name.as_str().trim_end_matches('.').to_owned())
        .unwrap_or_default();
    if text.is_empty() {
        ".".to_owned()
    } else {
        text
    }
}

/// Runs one discovery on `engine`: of `zone`, or of a name in it. With `keep`, the lists and
/// zones the engine cached stay; without it they are emptied first.
async fn run(
    engine: &Engine<WorldNet>,
    zone: &str,
    of_name: bool,
    rotation: u64,
    keep: bool,
) -> Run {
    if !keep {
        engine.cache.clear_lists();
    }
    fastrand::seed(rotation);
    let asked_before = engine.transport.log.lock().unwrap().len();
    *engine.transport.since.lock().unwrap() = asked_before;
    let recalled_before = engine.cache.cuts.audit.lock().unwrap().recalled.len();
    let result = if of_name {
        engine
            .discovery_of(&DomainName::parse(&format!("x.{zone}")).unwrap(), None)
            .await
    } else {
        engine
            .discovery(&DomainName::parse(zone).unwrap(), None)
            .await
    };
    let cause = match &result {
        Err(InspectorError::NoNameServers { cause, .. }) => Some(*cause),
        _ => None,
    };
    let (recalled, bases) = {
        let audit = engine.cache.cuts.audit.lock().unwrap();
        (
            audit.recalled[recalled_before..].to_vec(),
            audit.bases[recalled_before..].to_vec(),
        )
    };
    Run {
        result: format!("{result:?}"),
        cause,
        asked: engine.transport.log.lock().unwrap()[asked_before..].to_vec(),
        recalled,
        bases,
    }
}

fn engines(world: &Arc<Mutex<World>>) -> (Engine<WorldNet>, Engine<WorldNet>) {
    let hints: Vec<SocketAddr> = world
        .lock()
        .unwrap()
        .hints
        .iter()
        .map(|ip| SocketAddr::new(*ip, 53))
        .collect();
    let config = InspectorConfig {
        resolvers: Vec::new(),
        discovery: NsDiscovery::Iterative(hints),
        ns_cache_ttl: L,
        ..InspectorConfig::default()
    };
    let warm = Engine::new(config.clone(), WorldNet::new(Arc::clone(world))).unwrap();
    let mut cold = Engine::new(config, WorldNet::new(Arc::clone(world))).unwrap();
    cold.cache.cuts = CutMemory::with_limit(0);
    (warm, cold)
}

/// The adversary of a step of a schedule of `kind`, while it is present.
fn adversary(kind: Kind, rng: &mut fastrand::Rng, built: &Built) -> Capture {
    match kind {
        Kind::Root => {
            let tlds = ["org", "net", "com"];
            let mut lies = Vec::new();
            for tld in tlds {
                // A top-level domain served at a root hint address: answering as its server
                // there is the lie that matters most (X3).
                let at_hint = built.world.serves.iter().any(|(at, apexes)| {
                    built.world.hints.contains(at) && apexes.iter().any(|apex| apex == tld)
                });
                let choice = if at_hint { 6 } else { rng.u8(0..12) };
                let lie = match choice {
                    0 => RootLie::FakeGlue,
                    1 => {
                        let other = tlds[(tlds.iter().position(|t| *t == tld).unwrap() + 1) % 3];
                        RootLie::GluelessVia(other.to_owned())
                    }
                    2..=4 => RootLie::SomeRealSomeFake,
                    5 => RootLie::MultiLabel,
                    6 => RootLie::AsTldServer,
                    7 => RootLie::Unlike(rng.u8(0..3)),
                    8 => RootLie::Silent,
                    _ => continue,
                };
                if let RootLie::GluelessVia(other) = &lie
                    && !lies
                        .iter()
                        .any(|(lied, _): &(String, RootLie)| lied == other)
                {
                    lies.push((other.clone(), RootLie::FakeGlue));
                }
                lies.retain(|(lied, _)| lied != tld);
                lies.push((tld.to_owned(), lie));
            }
            Capture::Root(lies)
        }
        Kind::All => Capture::All,
        Kind::Below => {
            let mut held: Vec<IpAddr> = built
                .world
                .serves
                .iter()
                .map(|(at, _)| *at)
                .filter(|at| !built.world.hints.contains(at))
                .collect();
            rng.shuffle(&mut held);
            held.truncate(rng.usize(1..=2));
            Capture::At(held)
        }
        _ => Capture::None,
    }
}

/// The checks after one step. `Err` names the property and what was seen.
struct Step<'a> {
    kind: Kind,
    hints: &'a [IpAddr],
    now: Instant,
    captured_now: bool,
    /// The last instant an address was captured, if any.
    last_capture: Option<Instant>,
    /// The last instant a delegation changed, if any.
    last_change: Option<Instant>,
    history: &'a [Version],
    /// The lists and zones the engines cached are kept between discoveries.
    keep: bool,
}

impl Step<'_> {
    /// How long what a delegation or an adversary said can reach a result: the life of a cut
    /// when the list cache is emptied before every discovery, `ns_cache_ttl` when it is kept
    /// (a list found through a cut is cached for `ns_cache_ttl` from the cut's arrival).
    fn bound(&self) -> Duration {
        if self.keep { L } else { LIFE }
    }

    fn unchanged_for_life(&self) -> bool {
        self.last_change
            .is_none_or(|at| self.now >= at + self.bound())
    }

    fn adversary_gone_for_life(&self) -> bool {
        !self.captured_now
            && self
                .last_capture
                .is_none_or(|at| self.now >= at + self.bound())
    }

    /// I1, stronger form, and I3 a: every cut given out is a version of that delegation in the
    /// world's history within `(now − LIFE, now]`, and was given before its expiry.
    fn sound(&self, warm: &Run) -> Result<(), String> {
        for (cut, delegation, at, expires) in &warm.recalled {
            if at >= expires {
                return Err(format!(
                    "I3 a: a cut given out at or after its expiry: {cut:?}"
                ));
            }
            let names: BTreeSet<Vec<u8>> = delegation
                .names
                .iter()
                .map(|name| name.wire().to_vec())
                .collect();
            let glue: BTreeSet<(Vec<u8>, IpAddr)> = delegation.glue.iter().cloned().collect();
            let honest = self.history.iter().any(|version| {
                version.cut == *cut
                    && version.names == names
                    && glue.is_subset(&version.glue)
                    && version.from <= *at
                    && version.to.is_none_or(|to| to + LIFE > *at)
            });
            if !honest {
                return Err(format!(
                    "I1: a cut given to a clean discovery is not an honest delegation of the \
                     last ns_cache_ttl: {} {delegation:?}",
                    text_of(cut)
                ));
            }
        }
        Ok(())
    }

    /// I2 a, b, c.
    fn root_first(&self, warm: &Run, cold: &Run) -> Result<(), String> {
        let first = |run: &Run| {
            run.asked.first().map(|(server, ask, _)| {
                (
                    self.hints.contains(&server.ip()),
                    ask.name.clone(),
                    ask.rtype,
                )
            })
        };
        if let (Some(w), Some(c)) = (first(warm), first(cold))
            && (!w.0 || !c.0 || w.1 != c.1 || w.2 != c.2)
        {
            return Err(format!("I2 a: the first questions differ: {w:?} {c:?}"));
        }
        let cold_only_root = cold
            .asked
            .iter()
            .all(|(server, _, _)| self.hints.contains(&server.ip()));
        if cold_only_root
            && matches!(cold.cause, Some(DiscoveryFailure::RootUnreachable))
            && warm.result != cold.result
        {
            return Err(format!(
                "I2 b: cold failed at the root and warm differs: {} / {}",
                warm.result, cold.result
            ));
        }
        // With the list cache kept, one engine can answer from its cache where the other asks.
        if !self.keep
            && matches!(self.kind, Kind::Honest | Kind::Changing)
            && self.unchanged_for_life()
        {
            let (w, c) = (warm.root_tlds(self.hints), cold.root_tlds(self.hints));
            if !w.is_subset(&c) {
                return Err(format!("I2 c: warm asked the root about more: {w:?} {c:?}"));
            }
            if self.kind == Kind::Honest && w != c {
                return Err(format!(
                    "I2 c: warm and cold asked the root differently: {w:?} {c:?}"
                ));
            }
        }
        Ok(())
    }
}

/// Runs one schedule: `seed` for the world and the schedule, `rotation` for the servers'
/// order. Every property that fails is added to `failures`, with the seed and the step.
async fn schedule(
    seed: u64,
    rotation: u64,
    batch: bool,
    coverage: &mut Coverage,
    failures: &std::cell::RefCell<Vec<String>>,
) {
    let mut rng = fastrand::Rng::with_seed(seed);
    let mut built = generate(&mut rng);
    let kind = [
        Kind::Honest,
        Kind::Changing,
        Kind::Root,
        Kind::Root,
        Kind::All,
        Kind::Below,
        Kind::Flaky,
        Kind::Silent,
    ][rng.usize(..8)];
    if kind == Kind::Flaky {
        built.world.flaky = Some(rng.u64(..));
    }
    if kind == Kind::Root && rng.bool() {
        // The real root's answers lose their glue now and then (A6 at the root).
        built.world.strip_root = Some(rng.u64(..));
    }
    if kind == Kind::Silent {
        let mut below: Vec<IpAddr> = built
            .world
            .serves
            .iter()
            .map(|(at, _)| *at)
            .filter(|at| {
                !built.world.hints.contains(at)
                    && !matches!(at, IpAddr::V4(v4) if v4.octets()[..3] == [198, 51, 100])
            })
            .collect();
        rng.shuffle(&mut below);
        below.truncate(rng.usize(1..=3));
        built.world.silent = below;
    }
    // One schedule in three keeps the list cache, so that what is cached through a cut is
    // checked against its bound too.
    let keep = seed % 3 == 2;
    coverage.kept += usize::from(keep);
    let start = Instant::now();
    let mut history = versions(&built.world, start);
    let world = Arc::new(Mutex::new(built.world.clone()));
    let (mut warm, cold) = engines(&world);
    if batch {
        warm.transport.delay = Duration::from_millis(10);
    }
    let hints = built.world.hints.clone();
    let steps = rng.usize(8..=20);
    let capture_from = rng.usize(0..steps);
    let capture_to = capture_from + rng.usize(0..3);
    let mut last_capture: Option<Instant> = None;
    let mut last_change: Option<Instant> = None;
    for step in 0..steps {
        // Mostly within the life of a cut, now and then past it and past `ns_cache_ttl`.
        let pause = if rng.u8(0..5) == 0 {
            rng.u64(30..=400)
        } else {
            rng.u64(0..=20)
        };
        tokio::time::advance(Duration::from_secs(pause)).await;
        let now = Instant::now();
        let captured_now = step >= capture_from && step <= capture_to;
        let capture = if captured_now {
            adversary(kind, &mut rng, &built)
        } else {
            Capture::None
        };
        let captured_now = !matches!(capture, Capture::None);
        if kind == Kind::Changing && rng.u8(0..3) == 0 {
            let child = built.changeable[rng.usize(..built.changeable.len())].clone();
            let delete = rng.bool();
            redelegate(&mut built, &child, &mut history, now, delete);
            last_change = Some(now);
        }
        built.world.capture = capture;
        built.world.step = u64::try_from(step).unwrap();
        *world.lock().unwrap() = built.world.clone();
        let calls: Vec<(String, bool)> = (0..if batch { 3 } else { 1 })
            .map(|_| {
                (
                    built.zones[rng.usize(..built.zones.len())].clone(),
                    rng.bool(),
                )
            })
            .collect();
        let warm_runs: Vec<Run> = if batch {
            fastrand::seed(rotation);
            if !keep {
                warm.cache.clear_lists();
            }
            let before = warm.transport.log.lock().unwrap().len();
            *warm.transport.since.lock().unwrap() = before;
            let recalled_before = warm.cache.cuts.audit.lock().unwrap().recalled.len();
            let futures = calls.iter().map(|(zone, of_name)| {
                let warm = &warm;
                async move {
                    if *of_name {
                        format!(
                            "{:?}",
                            warm.discovery_of(
                                &DomainName::parse(&format!("x.{zone}")).unwrap(),
                                None
                            )
                            .await
                        )
                    } else {
                        format!(
                            "{:?}",
                            warm.discovery(&DomainName::parse(zone).unwrap(), None)
                                .await
                        )
                    }
                }
            });
            let results = futures_util::future::join_all(futures).await;
            let asked = warm.transport.log.lock().unwrap()[before..].to_vec();
            let recalled =
                warm.cache.cuts.audit.lock().unwrap().recalled[recalled_before..].to_vec();
            let bases = warm.cache.cuts.audit.lock().unwrap().bases[recalled_before..].to_vec();
            // Each run carries the questions and the cuts of the whole batch.
            results
                .into_iter()
                .map(|result| Run {
                    cause: None,
                    result,
                    asked: asked.clone(),
                    recalled: recalled.clone(),
                    bases: bases.clone(),
                })
                .collect()
        } else {
            let mut runs = Vec::new();
            for (zone, of_name) in &calls {
                runs.push(run(&warm, zone, *of_name, rotation, keep).await);
            }
            runs
        };
        let mut cold_runs = Vec::new();
        for (zone, of_name) in &calls {
            cold_runs.push(run(&cold, zone, *of_name, rotation, keep).await);
        }
        if captured_now {
            last_capture = Some(Instant::now());
        }
        let check = Step {
            kind,
            hints: &hints,
            now,
            captured_now,
            last_capture,
            last_change,
            history: &history,
            keep,
        };
        let fail = |property: String| {
            failures.borrow_mut().push(format!(
                "seed {seed}, rotation {rotation}, batch {batch}, kind {kind:?}, step {step}: \
                 {property}"
            ));
        };
        // I6: the memory's structure.
        let zones = warm.cache.cuts.zones();
        if zones.len() > super::cuts::MAX_REMEMBERED_CUTS {
            fail("I6: more cuts than the ceiling".to_owned());
        }
        for zone in &zones {
            if super::iterative::parent(zone) == Some(&[0][..]) {
                fail(format!("I6: a top-level domain is remembered: {zone:?}"));
            }
        }
        for (zone, from) in &warm.cache.cuts.audit.lock().unwrap().stored {
            if from.as_slice() == [0]
                || zone.len() <= from.len()
                || !super::iterative::is_within(zone, from)
            {
                fail(format!(
                    "I6: stored from the root or not below its parent: {zone:?} {from:?}"
                ));
            }
        }
        for (warm_run, cold_run) in warm_runs.iter().zip(&cold_runs) {
            coverage.discoveries += 1;
            coverage.succeeded += usize::from(warm_run.result.starts_with("Ok("));
            if !batch {
                coverage.recalled += warm_run.recalled.len();
            }
            let compare = |property: &str| -> Result<(), String> {
                if warm_run.result == cold_run.result || cold_run.exhausted() {
                    Ok(())
                } else {
                    Err(format!(
                        "{property}: warm {} / cold {}",
                        warm_run.result, cold_run.result
                    ))
                }
            };
            if batch {
                // Concurrency, with the questions and cuts of the whole batch: with no
                // adversary and no change the results are the cold ones; every cut given to a
                // batch none of whose questions went to a captured address is honest, except
                // under adversaries below the root, whose cuts are said where they hold; and
                // once the adversary or the change is gone for the bound, the results are the
                // cold ones.
                let clean = warm_run.clean();
                let result = match kind {
                    Kind::Honest => compare("I7"),
                    Kind::Changing if check.unchanged_for_life() => {
                        check.sound(warm_run).and_then(|()| compare("I7, I3 b"))
                    }
                    Kind::Changing | Kind::Flaky | Kind::Silent => check.sound(warm_run),
                    Kind::Root if clean => {
                        coverage.batch_adversary += 1;
                        check.sound(warm_run).and_then(|()| {
                            // Overlapping discoveries draw the servers' order in another
                            // sequence than one at a time; with the root's glue lost now and
                            // then, which root server is asked first decides the result, with
                            // the memory or without, so the results are compared only without
                            // that loss.
                            if check.adversary_gone_for_life() && built.world.strip_root.is_none() {
                                compare("I7, I5")
                            } else {
                                Ok(())
                            }
                        })
                    }
                    Kind::All | Kind::Below if clean && check.adversary_gone_for_life() => {
                        coverage.batch_adversary += 1;
                        compare("I7, I5")
                    }
                    _ => Ok(()),
                };
                if let Err(err) = result {
                    fail(err);
                }
                continue;
            }
            if let Err(err) = check.root_first(warm_run, cold_run) {
                fail(err);
            }
            // I2 d, detection during a capture of the root: the discovery with the memory
            // reports `RootUnreachable` and `answered_unlike_a_root` as the one without it,
            // unless it asked the root its first question and left out a question about a
            // top-level domain the interceptor answers unlike a root or not at all (the skip
            // section 8.12 accepts). Without a capture the flags are compared by I2 b.
            if captured_now && kind == Kind::Root {
                let detected = |run: &Run| {
                    (
                        matches!(run.cause, Some(DiscoveryFailure::RootUnreachable)),
                        run.result.contains("answered_unlike_a_root: true"),
                    )
                };
                coverage.detection_compared += 1;
                coverage.detected += usize::from(detected(cold_run).0);
                if detected(warm_run) != detected(cold_run) {
                    let (warm_tlds, cold_tlds) =
                        (warm_run.root_tlds(&hints), cold_run.root_tlds(&hints));
                    let first = calls[0].0.rsplit('.').next().unwrap_or_default().to_owned();
                    let telling = |tld: &String| match &built.world.capture {
                        Capture::Root(lies) => lies.iter().any(|(lied, lie)| {
                            lied == tld && matches!(lie, RootLie::Unlike(_) | RootLie::Silent)
                        }),
                        _ => false,
                    };
                    let explained =
                        warm_tlds.contains(&first) && cold_tlds.difference(&warm_tlds).any(telling);
                    if explained {
                        coverage.detection_skipped += 1;
                    } else {
                        fail(format!(
                            "I2 d: detection differs during a capture: warm {} / cold {}",
                            warm_run.result, cold_run.result
                        ));
                    }
                }
            }
            // I3 d: a list found through remembered cuts is stamped no later than the oldest
            // of them, so that it is served no longer than `ns_cache_ttl` from that cut.
            let (zone, of_name) = &calls[0];
            if !of_name && warm_run.result.starts_with("Ok(") && !warm_run.bases.is_empty() {
                let oldest = warm_run.bases.iter().min().copied();
                let stamp = warm.cache.stamp_of(&DomainName::parse(zone).unwrap());
                coverage.stamps_checked += 1;
                if let (Some(stamp), Some(oldest)) = (stamp, oldest)
                    && stamp > oldest
                {
                    fail(format!(
                        "I3 d: the list of {zone} is stamped after the oldest cut behind it"
                    ));
                }
            }
            let clean = warm_run.clean();
            match kind {
                Kind::Honest | Kind::Silent => {
                    if let Err(err) = check.sound(warm_run).and_then(|()| compare("I3 b, I4")) {
                        fail(err);
                    }
                    // I4: in an honest world every zone whose servers can be found gets its
                    // own NS set, with the memory and without.
                    let (zone, _) = &calls[0];
                    if kind == Kind::Honest && built.resolvable.contains(zone) {
                        for (what, run) in [("warm", warm_run), ("cold", cold_run)] {
                            if !run.exhausted()
                                && !(run.result.starts_with("Ok(")
                                    && run.result.contains("from_delegation: false"))
                            {
                                fail(format!(
                                    "I4: {what} did not find the zone's own NS set: {}",
                                    run.result
                                ));
                            }
                        }
                    }
                    // I4, time: no silent server is asked the same question twice in a
                    // discovery whose lookups the nesting limit does not put off.
                    if built.simple.contains(zone) {
                        let silent = &built.world.silent;
                        for (what, run) in [("warm", warm_run), ("cold", cold_run)] {
                            for (i, (server, ask, _)) in run.asked.iter().enumerate() {
                                if silent.contains(&server.ip())
                                    && run.asked[..i]
                                        .iter()
                                        .any(|(at, asked, _)| at == server && asked == ask)
                                {
                                    fail(format!(
                                        "I4: {what} asked a silent server the same question twice"
                                    ));
                                }
                            }
                        }
                    }
                    // I4: when every server answers; with silent servers, which of them a walk
                    // meets first is the rotation's draw, and the counts are not compared.
                    if kind == Kind::Honest
                        && !keep
                        && !cold_run.exhausted()
                        && warm_run.asked.len() > cold_run.asked.len()
                    {
                        fail(format!(
                            "I4: warm asked more: {} / {}",
                            warm_run.asked.len(),
                            cold_run.asked.len()
                        ));
                    }
                }
                Kind::Changing => {
                    if let Err(err) = check.sound(warm_run) {
                        fail(err);
                    }
                    if check.unchanged_for_life() {
                        if let Err(err) = compare("I3 b") {
                            fail(err);
                        }
                    } else if keep {
                        // A list cached before the change is served until its bound, with the
                        // memory and without; what the cuts gave is checked by `sound`.
                    } else if warm_run.result.contains("from_delegation: true")
                        && cold_run.result.starts_with("Ok(")
                        && cold_run.result.contains("from_delegation: false")
                    {
                        // I3 c: a remembered delegation whose servers do not help is learned
                        // again from the parent.
                        fail(format!(
                            "I3 c: not learned again: warm {} / cold {}",
                            warm_run.result, cold_run.result
                        ));
                    } else if warm_run.result != cold_run.result && !cold_run.exhausted() {
                        coverage.against_then += 1;
                        // I3 c: the cold result against the world as of the cuts given out.
                        let mut then = built.world.clone();
                        for (cut, delegation, _, _) in &warm_run.recalled {
                            let cut = text_of(cut);
                            let servers: Vec<(String, Vec<IpAddr>)> = delegation
                                .names
                                .iter()
                                .map(|ns| {
                                    let wire = ns.wire().to_vec();
                                    let glue = delegation
                                        .glue
                                        .iter()
                                        .filter(|(owner, _)| *owner == wire)
                                        .map(|(_, ip)| *ip)
                                        .collect();
                                    (ns.as_str().trim_end_matches('.').to_owned(), glue)
                                })
                                .collect();
                            for zone in &mut then.zones {
                                for (held, old) in &mut zone.delegations {
                                    if *held == cut {
                                        *old = servers.clone();
                                    }
                                }
                            }
                        }
                        let then = Arc::new(Mutex::new(then));
                        let (_, cold_then) = engines(&then);
                        let (zone, of_name) = &calls[0];
                        let against = run(&cold_then, zone, *of_name, rotation, false).await;
                        if warm_run.result != against.result {
                            fail(format!(
                                "I3 c: warm {} / cold now {} / cold then {}",
                                warm_run.result, cold_run.result, against.result
                            ));
                        }
                    }
                }
                Kind::Root => {
                    coverage.intercepted += usize::from(!clean);
                    if clean {
                        coverage.clean_after_root += 1;
                        // With the list cache kept, a list cached while the adversary was
                        // there is served for `ns_cache_ttl`, as in 0.4.0: equality waits for
                        // the bound (I5).
                        let equal = if keep { Ok(()) } else { compare("I1") };
                        if let Err(err) = check.sound(warm_run).and(equal) {
                            fail(err);
                        }
                    }
                    if clean && check.adversary_gone_for_life() {
                        coverage.kept_after_bound += usize::from(keep);
                        if let Err(err) = compare("I5") {
                            fail(err);
                        }
                    }
                }
                Kind::All | Kind::Below => {
                    coverage.after_below += usize::from(clean && check.adversary_gone_for_life());
                    coverage.kept_after_bound +=
                        usize::from(keep && clean && check.adversary_gone_for_life());
                    if clean
                        && check.adversary_gone_for_life()
                        && let Err(err) = compare("I5")
                    {
                        fail(err);
                    }
                }
                Kind::Flaky => {
                    if let Err(err) = check.sound(warm_run) {
                        fail(err);
                    }
                }
            }
        }
    }
}

/// What the schedules exercised, so that a run that checks nothing does not pass unseen.
#[derive(Debug, Default)]
struct Coverage {
    schedules: usize,
    discoveries: usize,
    succeeded: usize,
    recalled: usize,
    intercepted: usize,
    clean_after_root: usize,
    after_below: usize,
    against_then: usize,
    /// Schedules that kept the list cache.
    kept: usize,
    /// Discoveries compared at `ns_cache_ttl` after an adversary, with the list cache kept.
    kept_after_bound: usize,
    /// Discoveries during a capture of the root whose detection was compared, and how many of
    /// them the discovery without the memory detected.
    detection_compared: usize,
    detected: usize,
    /// Detections that differed by a skipped root question section 8.12 accepts.
    detection_skipped: usize,
    /// Lists whose stamp was checked against the cuts behind them.
    stamps_checked: usize,
    /// Overlapping discoveries checked under an adversary.
    batch_adversary: usize,
}

/// Panics when a property failed, naming every property that did with its first failure.
fn held(failures: &[String]) {
    let mut first: Vec<(String, &String)> = Vec::new();
    for failure in failures {
        let property = failure.split(": ").nth(1).unwrap_or_default().to_owned();
        if !first.iter().any(|(seen, _)| *seen == property) {
            first.push((property, failure));
        }
    }
    let properties: Vec<&str> = first
        .iter()
        .map(|(property, _)| property.as_str())
        .collect();
    assert!(
        first.is_empty(),
        "properties that failed: {properties:?}\n{}",
        first
            .iter()
            .map(|(_, failure)| failure.chars().take(600).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn seeds() -> u64 {
    std::env::var("ZONEWRIGHT_HARNESS_SEEDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(DEFAULT_SCHEDULES)
}

/// The bound on results (decision 135): a server that answers at the address of the server of
/// `org` during one discovery at 0 s plants the cut `example.org`. The cut is used for 30 s: a
/// discovery at 10 s finds the zone of `x.sub.example.org` at the interceptor's server, where
/// one without the memory finds the real one. The list found through it is cached as any list,
/// from the arrival of the cut: it is still served at 200 s and at 299 s, without a question,
/// and no longer at 300 s (`ns_cache_ttl`), when the real servers are found.
#[tokio::test(start_paused = true)]
async fn a_list_found_through_a_planted_cut_is_served_no_longer_than_ns_cache_ttl() {
    let mut built = Built {
        world: World {
            ttl: 86_400,
            ..World::default()
        },
        zones: Vec::new(),
        changeable: Vec::new(),
        resolvable: Vec::new(),
        simple: Vec::new(),
        next: 0,
    };
    let hint = IpAddr::from([198, 51, 100, 1]);
    let org = IpAddr::from([198, 51, 100, 11]);
    built.serve(hint, ".");
    built.world.hints = vec![hint];
    built.zone(".");
    built.zone("org").ns.push("a.nic.org".to_owned());
    built.zone("org").hosts.push(("a.nic.org".to_owned(), org));
    built.serve(org, "org");
    built.delegate(".", "org", vec![("a.nic.org".to_owned(), vec![org])]);
    built.in_zone("org", "example.org", 1);
    let real = built.in_zone("example.org", "sub.example.org", 1);
    let world = Arc::new(Mutex::new(built.world.clone()));
    let (warm, cold) = engines(&world);
    // 0 s: the address of `org`'s server answers for the adversary (A3) during one discovery.
    let start = Instant::now();
    world.lock().unwrap().capture = Capture::At(vec![org]);
    for e in [&warm, &cold] {
        let _ = e
            .discovery(&DomainName::parse("example.org").unwrap(), None)
            .await;
    }
    assert!(warm.cache.cuts.holds("example.org"));
    world.lock().unwrap().capture = Capture::None;
    let asked = DomainName::parse("x.sub.example.org").unwrap();
    let evil = |found: &super::Discovery| {
        found.servers().iter().all(|server| {
            server
                .addr
                .is_some_and(|at| super::testing::is_evil(at.ip()))
        })
    };
    // 10 s: through the planted cut, with the memory; the real server without it.
    tokio::time::advance(Duration::from_secs(10)).await;
    let planted = warm.discovery_of(&asked, None).await.unwrap();
    assert!(evil(&planted), "{planted:?}");
    let honest = cold.discovery_of(&asked, None).await.unwrap();
    assert_eq!(honest.servers()[0].addr.map(|at| at.ip()), Some(real[0]));
    // 200 s and 299 s: the cut is gone, the list found through it is served from the cache.
    for at in [200, 299] {
        tokio::time::advance(start + Duration::from_secs(at) - Instant::now()).await;
        assert!(!warm.cache.cuts.holds("example.org"));
        let calls = warm.transport.log.lock().unwrap().len();
        let cached = warm.discovery(planted.zone(), None).await.unwrap();
        assert_eq!(cached, planted, "{at} s");
        assert_eq!(warm.transport.log.lock().unwrap().len(), calls, "{at} s");
    }
    // 300 s: `ns_cache_ttl` after the cut arrived, the list and the zone of the name are gone.
    tokio::time::advance(Duration::from_secs(1)).await;
    let found = warm.discovery_of(&asked, None).await.unwrap();
    assert_eq!(found, cold.discovery_of(&asked, None).await.unwrap());
    assert!(!evil(&found));
}

/// Warm against cold over generated worlds and adversary schedules, one discovery at a time.
#[tokio::test(start_paused = true)]
async fn remembered_cuts_hold_the_invariants_over_adversary_schedules() {
    let mut coverage = Coverage::default();
    let failures = std::cell::RefCell::new(Vec::new());
    for seed in 0..seeds() {
        for rotation in 0..ROTATIONS {
            schedule(seed, rotation, false, &mut coverage, &failures).await;
            coverage.schedules += 1;
        }
    }
    held(&failures.into_inner());
    // Every kind of check ran, and the memory was used.
    let runs = coverage.discoveries / 10;
    assert!(coverage.succeeded > runs, "{coverage:?}");
    assert!(coverage.recalled > runs, "{coverage:?}");
    assert!(
        coverage.intercepted > 0 && coverage.clean_after_root > 0,
        "{coverage:?}"
    );
    assert!(coverage.after_below > 0, "{coverage:?}");
    assert!(coverage.kept_after_bound > 0, "{coverage:?}");
    assert!(coverage.stamps_checked > 0, "{coverage:?}");
    assert!(
        coverage.detection_compared > 0 && coverage.detected > 0,
        "{coverage:?}"
    );
}

/// The same with the discoveries of a step run at once on the warm engine.
#[tokio::test(start_paused = true)]
async fn remembered_cuts_hold_the_invariants_when_discoveries_overlap() {
    let mut coverage = Coverage::default();
    let failures = std::cell::RefCell::new(Vec::new());
    for seed in 0..seeds() / 2 {
        schedule(seed, 0, true, &mut coverage, &failures).await;
        coverage.schedules += 1;
    }
    held(&failures.into_inner());
    assert!(
        coverage.discoveries > 0 && coverage.kept > 0,
        "{coverage:?}"
    );
    assert!(coverage.batch_adversary > 0, "{coverage:?}");
}
