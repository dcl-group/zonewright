//! A table-driven [`Transport`] for the unit tests of discovery, classification, quorum and the
//! wait loop. It runs on tokio's clock, so tests with a paused clock are instant and exact.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use super::InspectorConfig;
use super::exchange::{Ask, Failure, Reply, ReplyRecord, Transport, character_strings};
use crate::name::TargetName;
use crate::record::{RecordData, RecordType};

/// What the fake does for one (server, name, type).
#[derive(Clone, Debug)]
pub(crate) enum Behavior {
    /// These outcomes in turn; the last one repeats.
    Seq(Vec<Result<Reply, Failure>>),
    /// Never answers.
    Hang,
}

/// A scripted question: the server asked, the name on the wire and the type code.
type Key = (SocketAddr, Vec<u8>, u16);

#[derive(Default)]
pub(crate) struct Fake {
    table: Mutex<HashMap<Key, (Behavior, usize)>>,
    pub(crate) calls: Mutex<Vec<(SocketAddr, Ask)>>,
    in_flight: AtomicUsize,
    pub(crate) peak: AtomicUsize,
    /// Every exchange takes this long before its outcome.
    pub(crate) delay: Mutex<Duration>,
    /// An exchange with one of these servers takes this much longer.
    slow: Mutex<HashMap<SocketAddr, Duration>>,
}

impl Fake {
    pub(crate) fn on(&self, server: SocketAddr, name: &str, rtype: RecordType, behavior: Behavior) {
        let key = (server, wire(name), rtype.code().unwrap());
        self.table.lock().unwrap().insert(key, (behavior, 0));
    }

    pub(crate) fn reply(
        &self,
        server: SocketAddr,
        name: &str,
        rtype: RecordType,
        outcome: Result<Reply, Failure>,
    ) {
        self.on(server, name, rtype, Behavior::Seq(vec![outcome]));
    }

    /// Makes every exchange with `server` take `delay` longer, so that a test decides the
    /// order in which the servers answer.
    pub(crate) fn slow(&self, server: SocketAddr, delay: Duration) {
        self.slow.lock().unwrap().insert(server, delay);
    }

    pub(crate) fn calls_of(&self, rtype: RecordType) -> usize {
        let code = rtype.code().unwrap();
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, ask)| ask.rtype == code)
            .count()
    }

    pub(crate) fn total_calls(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    /// Exchanges that have started and neither finished nor been dropped.
    pub(crate) fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::SeqCst)
    }
}

struct Flight<'a>(&'a AtomicUsize);

impl Drop for Flight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Transport for Fake {
    async fn exchange(&self, server: SocketAddr, ask: &Ask) -> Result<Reply, Failure> {
        self.calls.lock().unwrap().push((server, ask.clone()));
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        let _flight = Flight(&self.in_flight);
        let slow = self.slow.lock().unwrap().get(&server).copied();
        let delay = *self.delay.lock().unwrap() + slow.unwrap_or_default();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let behavior = {
            let mut table = self.table.lock().unwrap();
            match table.get_mut(&(server, ask.name.clone(), ask.rtype)) {
                None => Some(Err(Failure::Network("no entry in the fake".to_owned()))),
                Some((Behavior::Hang, _)) => None,
                Some((Behavior::Seq(outcomes), used)) => {
                    let index = (*used).min(outcomes.len() - 1);
                    *used += 1;
                    Some(outcomes[index].clone())
                }
            }
        };
        match behavior {
            Some(outcome) => outcome,
            None => std::future::pending().await,
        }
    }
}

pub(crate) fn addr(last: u8) -> SocketAddr {
    SocketAddr::from(([192, 0, 2, last], 53))
}

pub(crate) fn wire(name: &str) -> Vec<u8> {
    TargetName::parse(name).unwrap().wire().to_vec()
}

pub(crate) fn data(rtype: RecordType, text: &str) -> RecordData {
    RecordData::parse(rtype, text).unwrap()
}

pub(crate) fn rec(owner: &str, rtype: RecordType, ttl: u32, text: &str) -> ReplyRecord {
    let value = data(rtype, text);
    // A TXT record is served in the character-strings of its canonical wire form.
    let txt_strings = if rtype == RecordType::TXT {
        character_strings(&value.to_wire(rtype).unwrap()).unwrap()
    } else {
        Vec::new()
    };
    ReplyRecord {
        owner: wire(owner),
        rtype: rtype.code().unwrap(),
        ttl,
        data: Ok(value),
        txt_strings,
    }
}

/// A TXT record served in exactly these character-strings.
pub(crate) fn txt_in(owner: &str, ttl: u32, strings: &[&str]) -> ReplyRecord {
    let mut raw = Vec::new();
    for string in strings {
        raw.push(u8::try_from(string.len()).unwrap());
        raw.extend_from_slice(string.as_bytes());
    }
    ReplyRecord {
        owner: wire(owner),
        rtype: RecordType::TXT.code().unwrap(),
        ttl,
        data: Ok(RecordData::from_wire(RecordType::TXT, &raw).unwrap()),
        txt_strings: strings.iter().map(|string| string.len()).collect(),
    }
}

pub(crate) fn reply(rcode: u16, authoritative: bool, records: Vec<ReplyRecord>) -> Reply {
    Reply {
        rcode,
        authoritative,
        records,
        referral: false,
        delegation: Vec::new(),
        glue: Vec::new(),
        referral_ttl: 0,
        soa: Vec::new(),
    }
}

/// A negative answer with the SOA of `zone` in the authority section: NXDOMAIN, or NODATA
/// when `exists`. With `authoritative`, as a server of the zone gives it; without, as a
/// resolver does.
pub(crate) fn negative(zone: &str, exists: bool, authoritative: bool) -> Result<Reply, Failure> {
    let mut reply = reply(if exists { 0 } else { 3 }, authoritative, Vec::new());
    reply.soa.push(wire(zone));
    Ok(reply)
}

/// The SOA record of `zone`, as the answer to a question for it.
pub(crate) fn soa(zone: &str) -> ReplyRecord {
    rec(
        zone,
        RecordType::SOA,
        3600,
        "ns1.example.net. hostmaster.example.net. 1 7200 3600 1209600 300",
    )
}

/// A referral to `cut`: no AA, no answer, the NS names in the authority section and the given
/// addresses as glue in the additional section, all of them with a TTL of one day.
pub(crate) fn referral_to(cut: &str, servers: &[(&str, &[&str])]) -> Result<Reply, Failure> {
    referral_for(cut, servers, 86_400)
}

/// [`referral_to`], with `ttl` as the smallest TTL of its records.
pub(crate) fn referral_for(
    cut: &str,
    servers: &[(&str, &[&str])],
    ttl: u32,
) -> Result<Reply, Failure> {
    let mut reply = reply(0, false, Vec::new());
    reply.referral = true;
    reply.referral_ttl = ttl;
    for (ns, addresses) in servers {
        reply.delegation.push((wire(cut), wire(ns)));
        for address in *addresses {
            reply.glue.push((wire(ns), address.parse().unwrap()));
        }
    }
    Ok(reply)
}

pub(crate) fn ok(records: Vec<ReplyRecord>) -> Result<Reply, Failure> {
    Ok(reply(0, true, records))
}

pub(crate) fn nodata() -> Result<Reply, Failure> {
    Ok(reply(0, true, Vec::new()))
}

pub(crate) fn nxdomain() -> Result<Reply, Failure> {
    Ok(reply(3, true, Vec::new()))
}

pub(crate) fn config_with(resolvers: Vec<SocketAddr>) -> InspectorConfig {
    InspectorConfig {
        resolvers,
        ..InspectorConfig::default()
    }
}

// ---------------------------------------------------------------------------------------------
// A world of zones for the harness of design section 8.12 ("How it is checked"): a transport
// that answers any question from zone data, an honest DNS that can change, and an adversary
// that can capture addresses.

/// Whether the text name `name` is `apex` or below it.
pub(crate) fn within(name: &str, apex: &str) -> bool {
    apex == "." || name == apex || name.ends_with(&format!(".{apex}"))
}

/// The number of labels of a text name; zero for the root.
pub(crate) fn labels(name: &str) -> usize {
    if name == "." {
        0
    } else {
        name.split('.').count()
    }
}

/// The servers of a delegation: NS names with their glue.
pub(crate) type Servers = Vec<(String, Vec<std::net::IpAddr>)>;

/// One zone of the world: its apex, its own NS set, the cuts it delegates with their NS names
/// and glue, and its address and CNAME records.
#[derive(Clone, Debug, Default)]
pub(crate) struct Zone {
    pub(crate) apex: String,
    pub(crate) ns: Vec<String>,
    pub(crate) delegations: Vec<(String, Servers)>,
    pub(crate) hosts: Vec<(String, std::net::IpAddr)>,
    pub(crate) cnames: Vec<(String, String)>,
}

/// What an interceptor at the root's addresses says about one top-level domain (A1).
#[derive(Clone, Debug)]
pub(crate) enum RootLie {
    /// The real NS names, every one at an evil address.
    FakeGlue,
    /// NS names under another top-level domain, without glue; that domain is lied about too.
    GluelessVia(String),
    /// The real NS names, the first at its real address, the others at evil addresses.
    SomeRealSomeFake,
    /// A referral straight to the asked name's parent, below the top-level domain.
    MultiLabel,
    /// An answer unlike a root's: REFUSED, an answer without AA that is no referral, or an
    /// authoritative NXDOMAIN without the root's SOA.
    Unlike(u8),
    /// Nothing.
    Silent,
    /// At a root hint address that also serves the top-level domain (X3): as the root, the
    /// real referral; as the server of the top-level domain, a referral of the asked name's
    /// parent to an evil host.
    AsTldServer,
}

/// Who holds which addresses now.
#[derive(Clone, Debug, Default)]
pub(crate) enum Capture {
    /// Nobody: the honest DNS answers everywhere.
    #[default]
    None,
    /// A1: the root's addresses, with these lies per top-level domain; the others answered as
    /// the root does.
    Root(Vec<(String, RootLie)>),
    /// A2: every address answers as an evil host.
    All,
    /// A3: these addresses answer as evil hosts.
    At(Vec<std::net::IpAddr>),
}

/// The first evil address: evil hosts are 203.0.113.200 and up, run by the adversary at all
/// times. One at an even address answers with authority, one at an odd address refers one
/// label down to an even one.
pub(crate) const EVIL_FIRST: u8 = 200;

/// The world: the honest zones, which addresses serve which zones, the root hints, the
/// adversary of now, and the flakiness of the network (A6).
#[derive(Clone, Debug, Default)]
pub(crate) struct World {
    pub(crate) zones: Vec<Zone>,
    pub(crate) serves: Vec<(std::net::IpAddr, Vec<String>)>,
    pub(crate) hints: Vec<std::net::IpAddr>,
    pub(crate) capture: Capture,
    /// A6: drop some questions and answer some referrals without glue, by a hash of this seed,
    /// the question and the step, so both engines see the same network.
    pub(crate) flaky: Option<u64>,
    pub(crate) step: u64,
    pub(crate) ttl: u32,
    /// A6 at the root: the root's referrals lose their glue, by a hash of this seed, the
    /// question and the step.
    pub(crate) strip_root: Option<u64>,
    /// Addresses that never answer.
    pub(crate) silent: Vec<std::net::IpAddr>,
}

/// A hash for deterministic choices.
fn mix(parts: &[&[u8]]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in *part {
            h ^= u64::from(*byte);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn text_of(name: &[u8]) -> String {
    let text = TargetName::from_wire(name).unwrap().as_str().to_owned();
    if text == "." {
        text
    } else {
        text.trim_end_matches('.').to_owned()
    }
}

/// An evil address for `name`, even or odd as asked.
pub(crate) fn evil_addr(name: &str, odd: bool) -> std::net::IpAddr {
    let pick = u8::try_from(mix(&[name.as_bytes()]) % 26).unwrap() * 2;
    let last = EVIL_FIRST + pick + u8::from(odd);
    std::net::IpAddr::from([203, 0, 113, last])
}

/// Whether an address is an evil host.
pub(crate) fn is_evil(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V4(v4) if v4.octets()[..3] == [203, 0, 113] && v4.octets()[3] >= EVIL_FIRST)
}

impl World {
    fn zone(&self, apex: &str) -> Option<&Zone> {
        self.zones.iter().find(|zone| zone.apex == apex)
    }

    pub(crate) fn zone_mut(&mut self, apex: &str) -> Option<&mut Zone> {
        self.zones.iter_mut().find(|zone| zone.apex == apex)
    }

    /// The answer at `ip` to `ask`, and whether `ip` was captured. `repeat`: the asking engine
    /// asked `ip` the same question before.
    pub(crate) fn answer(
        &self,
        ip: std::net::IpAddr,
        ask: &Ask,
        repeat: bool,
    ) -> (Result<Reply, Failure>, bool) {
        let name = text_of(&ask.name);
        let rtype = RecordType::from_code(ask.rtype);
        match &self.capture {
            Capture::All => return (evil(ip, &name, rtype, self.ttl), true),
            Capture::At(held) if held.contains(&ip) => {
                return (evil(ip, &name, rtype, self.ttl), true);
            }
            Capture::Root(lies) if self.hints.contains(&ip) => {
                let tld = name.rsplit('.').next().unwrap_or_default().to_owned();
                let lie = lies.iter().find(|(lied, _)| *lied == tld && name != ".");
                if let Some((_, RootLie::AsTldServer)) = lie {
                    // Asked as the root: the real referral. Asked as the server of the
                    // top-level domain (the walk asks the same address again at the cut of the
                    // top-level domain, so the second question of a name goes here).
                    if !repeat {
                        return (self.honest_root(ip, &name, rtype, ask), true);
                    }
                    return (
                        self.root_lie(&tld, &RootLie::MultiLabel, &name, rtype),
                        true,
                    );
                }
                if let Some((_, lie)) = lie {
                    return (self.root_lie(&tld, lie, &name, rtype), true);
                }
                return (self.honest(ip, &name, rtype, ask), true);
            }
            _ => {}
        }
        if is_evil(ip) {
            return (evil(ip, &name, rtype, self.ttl), false);
        }
        if self.silent.contains(&ip) {
            return (Err(Failure::Timeout), false);
        }
        if let Some(seed) = self.flaky {
            let step = self.step.to_le_bytes();
            let roll = mix(&[
                &seed.to_le_bytes(),
                &ip.to_string().into_bytes(),
                &ask.name,
                &ask.rtype.to_le_bytes(),
                &step,
            ]);
            if roll.is_multiple_of(11) {
                return (Err(Failure::Timeout), false);
            }
        }
        (self.honest(ip, &name, rtype, ask), false)
    }

    /// The root zone's own answer at `ip`, as if it served nothing else.
    fn honest_root(
        &self,
        ip: std::net::IpAddr,
        name: &str,
        rtype: RecordType,
        ask: &Ask,
    ) -> Result<Reply, Failure> {
        let mut only_root = self.clone();
        only_root.serves = vec![(ip, vec![".".to_owned()])];
        only_root.honest(ip, name, rtype, ask)
    }

    fn honest(
        &self,
        ip: std::net::IpAddr,
        name: &str,
        rtype: RecordType,
        ask: &Ask,
    ) -> Result<Reply, Failure> {
        let Some((_, apexes)) = self.serves.iter().find(|(at, _)| *at == ip) else {
            return Err(Failure::Network("no host at the address".to_owned()));
        };
        let Some(zone) = apexes
            .iter()
            .filter(|apex| within(name, apex))
            .max_by_key(|apex| labels(apex))
            .and_then(|apex| self.zone(apex))
        else {
            return Ok(reply(5, false, Vec::new()));
        };
        let at_root = zone.apex == ".";
        // Below a delegation of the zone: a referral.
        if let Some((cut, servers)) = zone
            .delegations
            .iter()
            .filter(|(cut, _)| within(name, cut))
            .max_by_key(|(cut, _)| labels(cut))
        {
            let strip_root = at_root
                && self.strip_root.is_some_and(|seed| {
                    mix(&[
                        &seed.to_le_bytes(),
                        &ask.name,
                        &ask.rtype.to_le_bytes(),
                        &self.step.to_le_bytes(),
                        b"root",
                    ])
                    .is_multiple_of(2)
                });
            let strip = strip_root
                || self.flaky.is_some_and(|seed| {
                    mix(&[
                        &seed.to_le_bytes(),
                        &ask.name,
                        &ask.rtype.to_le_bytes(),
                        &self.step.to_le_bytes(),
                        b"glue",
                    ])
                    .is_multiple_of(5)
                });
            let mut answer = reply(0, false, Vec::new());
            answer.referral = true;
            answer.referral_ttl = self.ttl;
            for (ns, glue) in servers {
                answer.delegation.push((wire(cut), wire(ns)));
                if !strip {
                    for address in glue {
                        answer.glue.push((wire(ns), *address));
                    }
                }
            }
            return Ok(answer);
        }
        let apex = zone.apex.as_str();
        if name == apex && rtype == RecordType::NS {
            return ok(zone
                .ns
                .iter()
                .map(|ns| rec(apex, RecordType::NS, self.ttl, &format!("{ns}.")))
                .collect());
        }
        if name == apex && rtype == RecordType::SOA {
            return ok(vec![soa(apex)]);
        }
        if let Some((_, target)) = zone.cnames.iter().find(|(owner, _)| owner == name) {
            return ok(vec![rec(
                name,
                RecordType::CNAME,
                self.ttl,
                &format!("{target}."),
            )]);
        }
        let found: Vec<ReplyRecord> = zone
            .hosts
            .iter()
            .filter(|(owner, ip)| owner == name && rtype == RecordType::A && ip.is_ipv4())
            .map(|(owner, ip)| rec(owner, RecordType::A, self.ttl, &ip.to_string()))
            .collect();
        if !found.is_empty() {
            return ok(found);
        }
        let exists = name == apex
            || zone
                .hosts
                .iter()
                .map(|(owner, _)| owner)
                .chain(zone.cnames.iter().map(|(owner, _)| owner))
                .chain(zone.delegations.iter().map(|(cut, _)| cut))
                .any(|owner| within(owner, name));
        let mut answer = reply(if exists { 0 } else { 3 }, true, Vec::new());
        answer.soa.push(wire(apex));
        Ok(answer)
    }

    fn root_lie(
        &self,
        tld: &str,
        lie: &RootLie,
        name: &str,
        rtype: RecordType,
    ) -> Result<Reply, Failure> {
        let real: Vec<(String, Vec<std::net::IpAddr>)> = self
            .zone(".")
            .and_then(|root| root.delegations.iter().find(|(cut, _)| cut == tld))
            .map(|(_, servers)| servers.clone())
            .unwrap_or_default();
        let referral = |cut: &str, servers: Vec<(String, Vec<std::net::IpAddr>)>| {
            let mut answer = reply(0, false, Vec::new());
            answer.referral = true;
            answer.referral_ttl = self.ttl;
            for (ns, glue) in servers {
                answer.delegation.push((wire(cut), wire(&ns)));
                for address in glue {
                    answer.glue.push((wire(&ns), address));
                }
            }
            Ok(answer)
        };
        match lie {
            RootLie::FakeGlue => referral(
                tld,
                real.iter()
                    .map(|(ns, _)| (ns.clone(), vec![evil_addr(ns, false)]))
                    .collect(),
            ),
            RootLie::GluelessVia(other) => {
                referral(tld, vec![(format!("ns1.lie-{tld}.{other}"), Vec::new())])
            }
            RootLie::SomeRealSomeFake => referral(
                tld,
                real.iter()
                    .enumerate()
                    .map(|(i, (ns, glue))| {
                        if i == 0 {
                            (ns.clone(), glue.clone())
                        } else {
                            (ns.clone(), vec![evil_addr(ns, true)])
                        }
                    })
                    .collect(),
            ),
            RootLie::MultiLabel => {
                let cut = match name.split_once('.') {
                    Some((_, rest)) if labels(rest) >= 2 => rest.to_owned(),
                    _ => name.to_owned(),
                };
                if labels(&cut) < 2 {
                    return Ok(reply(5, false, Vec::new()));
                }
                referral(
                    &cut,
                    vec![(format!("ns.{cut}"), vec![evil_addr(&cut, false)])],
                )
            }
            RootLie::Unlike(0) => Ok(reply(5, false, Vec::new())),
            RootLie::Unlike(1) => Ok(reply(0, false, Vec::new())),
            RootLie::Unlike(_) => {
                let _ = rtype;
                Ok(reply(3, true, Vec::new()))
            }
            RootLie::Silent => Err(Failure::Timeout),
            // Answered in `answer`, which knows whether the question is asked again.
            RootLie::AsTldServer => Ok(reply(5, false, Vec::new())),
        }
    }
}

/// What an evil host answers: an address of its own for an address question; for other
/// questions, at an odd address a referral one label down to the even host of that name, at
/// an even address an authoritative answer claiming the name as its apex.
fn evil(ip: std::net::IpAddr, name: &str, rtype: RecordType, ttl: u32) -> Result<Reply, Failure> {
    if rtype == RecordType::A {
        return ok(vec![rec(
            name,
            RecordType::A,
            ttl,
            &evil_addr(name, false).to_string(),
        )]);
    }
    if rtype == RecordType::AAAA {
        let mut answer = reply(0, true, Vec::new());
        answer.soa.push(wire(name));
        return Ok(answer);
    }
    let odd = matches!(ip, std::net::IpAddr::V4(v4) if v4.octets()[3] % 2 == 1);
    if odd && labels(name) >= 2 {
        let mut answer = reply(0, false, Vec::new());
        answer.referral = true;
        answer.referral_ttl = ttl;
        let ns = format!("ns.{name}");
        answer.delegation.push((wire(name), wire(&ns)));
        answer.glue.push((wire(&ns), evil_addr(name, false)));
        return Ok(answer);
    }
    match rtype {
        RecordType::SOA => ok(vec![soa(name)]),
        RecordType::NS => ok(vec![rec(name, RecordType::NS, ttl, &format!("ns.{name}."))]),
        _ => {
            let mut answer = reply(0, true, Vec::new());
            answer.soa.push(wire(name));
            Ok(answer)
        }
    }
}

/// A transport over a [`World`] shared by several engines, with a log per engine: the server,
/// the question and whether the server's address was captured when it was asked.
pub(crate) struct WorldNet {
    pub(crate) world: std::sync::Arc<Mutex<World>>,
    pub(crate) log: Mutex<Vec<(SocketAddr, Ask, bool)>>,
    /// Every exchange takes this long.
    pub(crate) delay: Duration,
    /// Where the current discovery's questions begin in `log`.
    pub(crate) since: Mutex<usize>,
}

impl WorldNet {
    pub(crate) fn new(world: std::sync::Arc<Mutex<World>>) -> WorldNet {
        WorldNet {
            world,
            log: Mutex::new(Vec::new()),
            delay: Duration::ZERO,
            since: Mutex::new(0),
        }
    }
}

impl Transport for WorldNet {
    async fn exchange(&self, server: SocketAddr, ask: &Ask) -> Result<Reply, Failure> {
        let (outcome, captured, silent) = {
            let world = self.world.lock().unwrap();
            let since = *self.since.lock().unwrap();
            let repeat = self.log.lock().unwrap()[since..]
                .iter()
                .any(|(at, asked, _)| *at == server && asked == ask);
            let (outcome, captured) = world.answer(server.ip(), ask, repeat);
            (outcome, captured, world.silent.contains(&server.ip()))
        };
        self.log
            .lock()
            .unwrap()
            .push((server, ask.clone(), captured));
        if silent && !captured {
            return std::future::pending().await;
        }
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        outcome
    }
}
