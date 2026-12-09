//! Name-server discovery (design section 8.3).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream;
use tokio::time::Instant;

use super::answer::Mode;
use super::cuts::CutMemory;
use super::exchange::{Ask, Reply, Transport};
use super::iterative::{Descent, is_within};
use super::{
    AddressRefusal, Answer, Engine, InspectorError, NameServer, NotAsked, NsDiscovery, NsSource,
    Question, TARGET, Until, at, authority_name,
};
use crate::name::{DomainName, TargetName};
use crate::record::RecordType;
use crate::stop;

/// Most distinct NS names of one zone.
pub(crate) const MAX_NS_NAMES: usize = 16;
/// Most addresses of one NS name and family.
pub(crate) const MAX_ADDRESSES_PER_NAME: usize = 8;
/// Address lookups running at the same time during one discovery.
pub(crate) const ADDRESS_LOOKUPS_AT_ONCE: usize = 8;
/// Most zones in the cache.
pub(crate) const MAX_CACHED_ZONES: usize = 256;

/// How many times the search for the zone of a name moves one label up. It moves up only from
/// a name that is a CNAME, or whose negative answer names no zone; one step is the usual case.
pub(crate) const MAX_ZONE_CLIMB: usize = 8;

/// The type code of SOA.
const TYPE_SOA: u16 = 6;

/// The detail of a discovery that the deadline of its call ended.
const CUT_BY_DEADLINE: &str = "discovery did not finish before the deadline of the call";

/// The port discovered servers are queried on.
const DNS_PORT: u16 = 53;

/// The name servers of one zone and where the list came from: the result of
/// [`Inspector::discover`](super::Inspector::discover) and of
/// [`Inspector::discover_zone_of`](super::Inspector::discover_zone_of).
///
/// The value pins a source. [`Inspector::observe_at`](super::Inspector::observe_at) and
/// [`Inspector::wait_at`](super::Inspector::wait_at) ask exactly these servers, so every row
/// of a check made with one `Discovery` comes from the same servers, found the same way,
/// whatever happens to the cache or to the delegation in between. It has no public
/// constructor: a list of the application's own choosing is a static list
/// ([`NsDiscovery::Static`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Discovery {
    zone: DomainName,
    servers: Vec<NameServer>,
    source: NsSource,
    from_delegation: bool,
}

impl Discovery {
    /// The zone the servers were found for: the name given to
    /// [`Inspector::discover`](super::Inspector::discover), or the apex of the zone that
    /// [`Inspector::discover_zone_of`](super::Inspector::discover_zone_of) found for a name.
    #[must_use]
    pub fn zone(&self) -> &DomainName {
        &self.zone
    }

    /// The servers, those that are not asked included ([`NameServer::not_asked`]), in the
    /// order discovery returned them.
    #[must_use]
    pub fn servers(&self) -> &[NameServer] {
        &self.servers
    }

    /// Where the list came from.
    #[must_use]
    pub fn source(&self) -> NsSource {
        self.source
    }

    /// True when the list is not the zone's own NS set but the delegation its parent holds:
    /// discovery from the root ([`NsDiscovery::Iterative`]) found the zone delegated and got
    /// the NS set with authority from none of the delegated servers (all of them silent, lame
    /// or refusing), so it returned the name servers the parent names, with the parent's glue
    /// for those inside the zone. False for every other list.
    ///
    /// Such a list is complete as the parent gave it (a delegation with an NS value that
    /// cannot be read, with more than 16 NS names or with more than 8 glue addresses for a
    /// name and family is an error, as for the zone's own NS set), but the zone itself has
    /// not confirmed it, and it can differ from the NS set the zone would give. It is never
    /// cached. An application that requires the zone's own answer treats a list with this
    /// flag as not established; [`Report::from_delegation`](super::Report::from_delegation)
    /// repeats it for a wait.
    #[must_use]
    pub fn from_delegation(&self) -> bool {
        self.from_delegation
    }

    /// The servers, by value.
    #[must_use]
    pub fn into_servers(self) -> Vec<NameServer> {
        self.servers
    }
}

/// Why discovery did not establish the name servers of a zone: the `cause` of
/// [`InspectorError::NoNameServers`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DiscoveryFailure {
    /// The discovery timeout passed, or the deadline of a call made through
    /// [`Inspector::within`](super::Inspector::within).
    TimedOut,
    /// Discovery from the root ([`NsDiscovery::Iterative`]): no root server gave a referral or
    /// an authoritative answer. None of them answered, or what answered at their addresses
    /// was not a root server, as in a network that redirects DNS to a resolver of its own:
    /// an answer without the AA flag, or an authoritative answer about a name below a
    /// top-level domain, which a root server does not give (an NXDOMAIN with the root's SOA,
    /// for a top-level domain that does not exist, excepted).
    /// The application decides what to ask instead; nothing falls back to the resolvers on
    /// its own.
    RootUnreachable,
    /// Discovery from the root ([`NsDiscovery::Iterative`]): a server answered with authority
    /// that the name does not exist, has no NS set, or is a CNAME. The name is not a delegated
    /// zone, and repeating the call does not help while that is so
    /// ([`InspectorError::is_retryable`] is false).
    NotDelegated,
    /// Anything else: no resolver returned an NS set, an address lookup failed, a value could
    /// not be read. The detail of the error says which.
    Other,
}

/// Discovered server lists by zone, with the time they were stored. Failures are not cached,
/// with one exception the application turns on: that the root was found unreachable
/// ([`InspectorConfig::root_unreachable_ttl`](super::InspectorConfig::root_unreachable_ttl)).
#[derive(Debug, Default)]
pub(crate) struct NsCache {
    entries: Mutex<HashMap<DomainName, (Instant, Vec<NameServer>)>>,
    /// The zone found for a name, with the time it was stored: what
    /// [`Engine::discovery_of`] learned, so that a second look at the same name within the
    /// lifetime of the cache asks nothing.
    zones: Mutex<HashMap<DomainName, (Instant, DomainName)>>,
    /// When a discovery from the root last found the root unreachable, what it said, and
    /// whether a root address answered unlike a root server.
    root_unreachable: Mutex<Option<(Instant, String, bool)>>,
    /// The zone cuts discoveries from the root learned (design section 8.12, "Delegations
    /// remembered between discoveries"). Not a failure: only referrals that were followed.
    pub(crate) cuts: CutMemory,
}

impl NsCache {
    /// The list stored for `zone` if it is younger than `ttl`.
    fn get(&self, zone: &DomainName, ttl: Duration) -> Option<Vec<NameServer>> {
        Some(self.get_stamped(zone, ttl)?.1)
    }

    /// [`NsCache::get`], with the time the list was discovered.
    fn get_stamped(&self, zone: &DomainName, ttl: Duration) -> Option<(Instant, Vec<NameServer>)> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        match entries.get(zone) {
            Some((stored, servers)) if stored.elapsed() < ttl => Some((*stored, servers.clone())),
            Some(_) => {
                entries.remove(zone);
                None
            }
            None => None,
        }
    }

    /// Stores the list for `zone`, discovered just now, evicting the oldest entry when the
    /// cache is full. Only for a list that was discovered by this call: a list taken from the
    /// cache keeps its age. Returns the time it is stamped with: now, or `basis` when that is
    /// earlier, the time of the oldest referral of the remembered cuts the discovery used, so
    /// that a list is never younger than what it was found through.
    fn put(&self, zone: &DomainName, servers: Vec<NameServer>, basis: Option<Instant>) -> Instant {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.contains_key(zone) && entries.len() >= MAX_CACHED_ZONES {
            let oldest = entries
                .iter()
                .min_by_key(|(_, (stored, _))| *stored)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                entries.remove(&oldest);
            }
        }
        let now = earliest(Instant::now(), basis);
        entries.insert(zone.clone(), (now, servers));
        now
    }

    /// The zone stored for `name` if the entry is younger than `ttl`.
    fn zone_of(&self, name: &DomainName, ttl: Duration) -> Option<DomainName> {
        let mut zones = self.zones.lock().unwrap_or_else(PoisonError::into_inner);
        match zones.get(name) {
            Some((stored, zone)) if stored.elapsed() < ttl => Some(zone.clone()),
            Some(_) => {
                zones.remove(name);
                None
            }
            None => None,
        }
    }

    /// Stores the zone of `name`, evicting the oldest entry when the cache is full. The entry
    /// is as old as the list of the zone it points to, `listed`, so it never outlives that
    /// list: a name first seen late in the life of a list expires with the list.
    fn put_zone_of(&self, name: &DomainName, zone: &DomainName, listed: Instant) {
        let mut zones = self.zones.lock().unwrap_or_else(PoisonError::into_inner);
        if !zones.contains_key(name) && zones.len() >= MAX_CACHED_ZONES {
            let oldest = zones
                .iter()
                .min_by_key(|(_, (stored, _))| *stored)
                .map(|(name, _)| name.clone());
            if let Some(oldest) = oldest {
                zones.remove(&oldest);
            }
        }
        zones.insert(name.clone(), (listed, zone.clone()));
    }

    /// Notes that a discovery from the root found the root unreachable just now, and whether a
    /// root address answered unlike a root server.
    pub(crate) fn note_root_unreachable(&self, detail: &str, answered_unlike_a_root: bool) {
        let mut noted = self
            .root_unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *noted = Some((Instant::now(), detail.to_owned(), answered_unlike_a_root));
    }

    /// Forgets that the root was found unreachable: a root server has answered since.
    pub(crate) fn forget_root_unreachable(&self) {
        let mut noted = self
            .root_unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *noted = None;
    }

    /// How long ago the root was found unreachable, what was said then and whether a root
    /// address answered unlike a root server, while that is younger than `ttl`.
    fn root_unreachable(&self, ttl: Duration) -> Option<(Duration, String, bool)> {
        let mut noted = self
            .root_unreachable
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match noted.as_ref() {
            Some((at, detail, unlike)) if at.elapsed() < ttl => {
                Some((at.elapsed(), detail.clone(), *unlike))
            }
            Some(_) => {
                *noted = None;
                None
            }
            None => None,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Forgets every list and every zone of a name, and keeps the remembered cuts.
    /// The time the list of `zone` is stamped with, if one is stored.
    #[cfg(test)]
    pub(crate) fn stamp_of(&self, zone: &DomainName) -> Option<Instant> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(zone)
            .map(|(stamp, _)| *stamp)
    }

    #[cfg(test)]
    pub(crate) fn clear_lists(&self) {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.zones
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }
}

/// `at`, or `basis` when that is earlier.
fn earliest(at: Instant, basis: Option<Instant>) -> Instant {
    basis.map_or(at, |basis| basis.min(at))
}

/// Why an address is refused, or `None` when it is usable.
///
/// The policy follows the IANA special-purpose address registries
/// (<https://www.iana.org/assignments/iana-ipv4-special-registry/>,
/// <https://www.iana.org/assignments/iana-ipv6-special-registry/>, both as updated 2025-10-09)
/// and the IPv6 address space registry
/// (<https://www.iana.org/assignments/ipv6-address-space/>):
///
/// - Always refused: blocks that are not globally reachable and are not private use, and blocks
///   that cannot hold a name server — unspecified, loopback, link-local, multicast, `240.0.0.0/4`
///   with the limited broadcast address, `192.0.0.0/24` (IETF protocol assignments) except the
///   two entries the registry marks globally reachable (`192.0.0.9`, PCP anycast, RFC 7723;
///   `192.0.0.10`, TURN anycast, RFC 8155), `192.88.99.0/24` (deprecated 6to4 relay anycast,
///   RFC 7526), `198.18.0.0/15` (benchmarking, RFC 2544), IPv4-mapped `::ffff:0:0/96` (the
///   registry marks it neither a destination nor globally reachable) and IPv4-compatible `::/96`
///   (deprecated, RFC 4291 section 2.5.5.1), whatever IPv4 address they carry, every other IPv6
///   address outside the global unicast space `2000::/3` except the two translation prefixes
///   below (this covers `100::/64`, `100:0:0:1::/64` and `5f00::/16`), and the parts of
///   `2001::/23` that the registry does not mark globally reachable (`2001:2::/48`
///   benchmarking, `2001:10::/28` deprecated ORCHID, and the unassigned rest).
/// - Refused unless private addresses are allowed: `10.0.0.0/8`, `172.16.0.0/12`,
///   `192.168.0.0/16` (RFC 1918), `100.64.0.0/10` (RFC 6598), `fc00::/7` (RFC 4193), the
///   deprecated site-local `fec0::/10` (RFC 3879) and the local-use translation prefix
///   `64:ff9b:1::/48` (RFC 8215; the registry marks it forwardable but not globally reachable).
/// - IPv6 forms that route to an embedded IPv4 address get the IPv4 rules for that address: the
///   NAT64 well-known prefix `64:ff9b::/96` (RFC 6052), 6to4 `2002::/16` (RFC 3056), Teredo
///   `2001::/32` (RFC 4380: both the server address and the de-obfuscated client address), and
///   an ISATAP interface identifier `0:5efe:a.b.c.d` or `200:5efe:a.b.c.d` under any global
///   prefix other than Teredo's, whose last 64 bits are not an interface identifier (RFC 5214
///   section 6.1).
/// - The documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
///   `2001:db8::/32`, `3fff::/20`) are accepted on purpose, although the registries mark them
///   not globally reachable: they are routed nowhere, so a query to them times out and
///   satisfies nothing, they cannot point the process at a host of its own network, and test
///   fixtures use them.
pub(crate) fn refusal(ip: IpAddr, allow_private: bool) -> Option<AddressRefusal> {
    match ip {
        IpAddr::V4(v4) => refusal_v4(v4, allow_private),
        IpAddr::V6(v6) => refusal_v6(v6, allow_private),
    }
}

fn refusal_v4(ip: Ipv4Addr, allow_private: bool) -> Option<AddressRefusal> {
    let [a, b, c, d] = ip.octets();
    if a == 0 {
        Some(AddressRefusal::Unspecified)
    } else if ip.is_loopback() {
        Some(AddressRefusal::Loopback)
    } else if ip.is_link_local() {
        Some(AddressRefusal::LinkLocal)
    } else if ip.is_multicast() {
        Some(AddressRefusal::Multicast)
    } else if a >= 240 {
        // 240.0.0.0/4 is reserved and holds the limited broadcast address.
        Some(AddressRefusal::Reserved)
    } else if (a, b, c) == (192, 0, 0) {
        // PCP anycast 192.0.0.9 and TURN anycast 192.0.0.10 are globally reachable.
        if d == 9 || d == 10 {
            None
        } else {
            Some(AddressRefusal::ProtocolAssignment)
        }
    } else if (a, b, c) == (192, 88, 99) {
        Some(AddressRefusal::Relay6to4)
    } else if a == 198 && (b & 0xfe) == 18 {
        Some(AddressRefusal::Benchmarking)
    } else if allow_private {
        None
    } else if ip.is_private() {
        Some(AddressRefusal::Private)
    } else if a == 100 && (64..128).contains(&b) {
        Some(AddressRefusal::SharedAddressSpace)
    } else {
        None
    }
}

/// The IPv4 address in the 32 bits that start at segment `at`.
fn v4_at(segments: &[u16; 8], at: usize) -> Ipv4Addr {
    let high = segments.get(at).copied().unwrap_or(0);
    let low = segments.get(at + 1).copied().unwrap_or(0);
    Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))
}

fn refusal_v6(ip: Ipv6Addr, allow_private: bool) -> Option<AddressRefusal> {
    let s = ip.segments();
    let [s0, s1, s2, s3, s4, s5, _, _] = s;
    if ip.is_unspecified() {
        return Some(AddressRefusal::Unspecified);
    }
    if ip.is_loopback() {
        return Some(AddressRefusal::Loopback);
    }
    if (s0, s1, s2, s3, s4) == (0, 0, 0, 0, 0) {
        return Some(if s5 == 0xffff {
            AddressRefusal::Ipv4Mapped
        } else if s5 == 0 {
            AddressRefusal::Ipv4Compatible
        } else {
            AddressRefusal::NotGlobalUnicast
        });
    }
    // NAT64 well-known prefix 64:ff9b::/96.
    if (s0, s1, s2, s3, s4, s5) == (0x64, 0xff9b, 0, 0, 0, 0) {
        return refusal_v4(v4_at(&s, 6), allow_private);
    }
    // Local-use IPv4/IPv6 translation prefix 64:ff9b:1::/48.
    if (s0, s1, s2) == (0x64, 0xff9b, 1) {
        return private(AddressRefusal::LocalTranslation, allow_private);
    }
    if s0 & 0xffc0 == 0xfe80 {
        return Some(AddressRefusal::LinkLocal);
    }
    if ip.is_multicast() {
        return Some(AddressRefusal::Multicast);
    }
    if s0 & 0xfe00 == 0xfc00 {
        return private(AddressRefusal::UniqueLocal, allow_private);
    }
    if s0 & 0xffc0 == 0xfec0 {
        return private(AddressRefusal::SiteLocal, allow_private);
    }
    if s0 & 0xe000 != 0x2000 {
        return Some(AddressRefusal::NotGlobalUnicast);
    }
    if (s0, s1) == (0x2001, 0) {
        // Teredo: the last 64 bits are flags, a port and the client's address, not an interface
        // identifier, so the ISATAP rule below does not apply. Flags 0 and the obfuscated port
        // `0x5efe` would otherwise read the inverted client address as an ISATAP IPv4 address.
        return refusal_2001(&s, allow_private);
    }
    let prefix = if s0 == 0x2002 {
        // 6to4: the IPv4 address follows the 16-bit prefix.
        refusal_v4(v4_at(&s, 1), allow_private)
    } else if s0 == 0x2001 && s1 < 0x0200 {
        // 2001::/23, IETF protocol assignments: only the entries marked globally reachable.
        refusal_2001(&s, allow_private)
    } else {
        None
    };
    prefix.or_else(|| isatap(&s, allow_private))
}

/// `reason` unless private addresses are allowed.
fn private(reason: AddressRefusal, allow_private: bool) -> Option<AddressRefusal> {
    if allow_private { None } else { Some(reason) }
}

/// The IPv4 rules for the address in an ISATAP interface identifier (RFC 5214 section 6.1:
/// `00-00-5E-FE` followed by the IPv4 address, with the universal/local and group bits of the
/// first octet free).
fn isatap(s: &[u16; 8], allow_private: bool) -> Option<AddressRefusal> {
    let [_, _, _, _, s4, s5, _, _] = *s;
    if s4 & 0xfcff == 0 && s5 == 0x5efe {
        refusal_v4(v4_at(s, 6), allow_private)
    } else {
        None
    }
}

/// An address in `2001::/23`.
fn refusal_2001(s: &[u16; 8], allow_private: bool) -> Option<AddressRefusal> {
    let [_, s1, s2, s3, s4, s5, s6, s7] = *s;
    match s1 {
        // Teredo: server IPv4 in bits 32..64, the client IPv4 inverted in the last 32 bits.
        0x0000 => {
            let client = Ipv4Addr::from(!u32::from(v4_at(s, 6)));
            refusal_v4(v4_at(s, 2), allow_private).or_else(|| refusal_v4(client, allow_private))
        }
        // PCP, TURN and DNS-SD SRP anycast: 2001:1::1, ::2, ::3.
        0x0001 if (s2, s3, s4, s5, s6) == (0, 0, 0, 0, 0) && (1..=3).contains(&s7) => None,
        // Benchmarking 2001:2::/48.
        0x0002 if s2 == 0 => Some(AddressRefusal::Benchmarking),
        // AMT 2001:3::/32.
        0x0003 => None,
        // AS112-v6 2001:4:112::/48.
        0x0004 if s2 == 0x0112 => None,
        // ORCHIDv2 2001:20::/28 and DETs 2001:30::/28.
        0x0020..=0x003f => None,
        // Documentation 2001:db8::/32 lies outside 2001::/23; see the policy above.
        _ => Some(AddressRefusal::ProtocolAssignment),
    }
}

/// Where a list of [`Engine::locate`] came from.
#[derive(Clone, Copy)]
enum Origin {
    /// The cache, where it was stored at this time.
    Cache(Instant),
    /// This call discovered it. Not cacheable when it is the delegation's list.
    Discovered {
        /// The flag of [`Engine::discover`].
        cacheable: bool,
    },
}

/// What the answer to the question `name SOA` says about the zone `name` belongs to.
pub(crate) enum ZoneHint {
    /// The name has a SOA record: it is the apex of its zone.
    Apex,
    /// A negative answer whose authority section holds the SOA of this zone, in wire form;
    /// the name is at or below it.
    Zone(Vec<u8>),
    /// The answer tells that the name is not an apex and does not name the zone: the name is
    /// a CNAME (a CNAME cannot stand at an apex, and the authority section of such an answer
    /// may describe the zone of the target), or the negative answer carries no usable SOA.
    /// The zone of the name is the zone of the name one label up.
    Above,
    /// No statement about the name; the kind of the answer, for the error.
    Nothing(&'static str),
}

/// Reads the answer to `name SOA`.
///
/// The SOA of a negative answer is owned by the apex of the zone the answer comes from
/// (RFC 2308 section 3). It is taken when the authority section holds SOA records of exactly
/// one owner and the asked name is below that owner; a negative answer that names the asked
/// name itself as the zone contradicts itself and says nothing.
pub(crate) fn zone_hint(answer: &Answer, reply: Option<&Reply>, name: &[u8]) -> ZoneHint {
    match answer {
        Answer::Records { .. } => ZoneHint::Apex,
        Answer::Cname(_) => ZoneHint::Above,
        Answer::NoData | Answer::NxDomain => soa_zone(
            reply.map(|reply| reply.soa.as_slice()).unwrap_or_default(),
            name,
        ),
        other => ZoneHint::Nothing(other.kind()),
    }
}

/// What a negative answer to `name SOA` says whose authority section holds SOA records of
/// these owners.
pub(crate) fn soa_zone(owners: &[Vec<u8>], name: &[u8]) -> ZoneHint {
    match owners.split_first() {
        Some((owner, rest)) if rest.iter().all(|other| other == owner) => {
            if owner.as_slice() == name {
                ZoneHint::Nothing("an answer that contradicts itself")
            } else if is_within(name, owner) {
                ZoneHint::Zone(owner.clone())
            } else {
                ZoneHint::Above
            }
        }
        _ => ZoneHint::Above,
    }
}

/// The owner name a wire name stands for; `None` when it is not one a zone can have.
pub(crate) fn owner_name(wire: &[u8]) -> Option<DomainName> {
    TargetName::from_wire(wire).ok()?.to_domain_name()
}

/// The error of the search for the zone of a name once that zone is known (design section
/// 8.13). [`DiscoveryFailure::NotDelegated`] says that a name is not a delegated zone, which is
/// never the answer to "the zone of this name": the zone was named by its servers' own answer,
/// so servers that then answer that it has no NS set, or is a CNAME, contradict themselves.
/// That is [`DiscoveryFailure::Other`], retryable like any failure of the servers.
fn not_delegated_is_other(error: InspectorError) -> InspectorError {
    match error {
        InspectorError::NoNameServers {
            zone,
            detail,
            cause: DiscoveryFailure::NotDelegated,
            ..
        } => InspectorError::no_servers(
            &zone,
            &format!(
                "the servers that named the zone of the name do not answer for it as a zone: \
                 {detail}"
            ),
        ),
        other => other,
    }
}

impl<T: Transport> Engine<T> {
    /// The authoritative servers of `zone`, by the configured discovery.
    pub(crate) async fn name_servers(
        &self,
        zone: &DomainName,
    ) -> Result<Vec<NameServer>, InspectorError> {
        Ok(self.discovery(zone, None).await?.into_servers())
    }

    /// The authoritative servers of `zone` with their source, found no later than `until`.
    pub(crate) async fn discovery(
        &self,
        zone: &DomainName,
        until: Until,
    ) -> Result<Discovery, InspectorError> {
        let (servers, from_delegation) = match &self.config.discovery {
            NsDiscovery::Static(servers) => (servers.clone(), false),
            NsDiscovery::Recursive | NsDiscovery::Iterative(_) => {
                self.discover_cached(zone, until).await?
            }
        };
        Ok(Discovery {
            zone: zone.clone(),
            servers,
            from_delegation,
            source: self.config.source(),
        })
    }

    /// The zone `name` belongs to and its authoritative servers with their source, found no
    /// later than `until` (design section 8.13).
    ///
    /// With a static list the given servers say which zone it is and are its servers; nothing
    /// is cached, as for every use of a static list. Otherwise the zone found for the name and
    /// the list of that zone are cached like the lists of [`Engine::discovery`], and a call
    /// that finds both in the cache asks nothing.
    pub(crate) async fn discovery_of(
        &self,
        name: &DomainName,
        until: Until,
    ) -> Result<Discovery, InspectorError> {
        let source = self.config.source();
        if let NsDiscovery::Static(servers) = &self.config.discovery {
            let addresses: Vec<SocketAddr> =
                servers.iter().filter_map(NameServer::query_addr).collect();
            let mode = Mode::Server {
                require_aa: !self.config.reads_without_aa(source),
            };
            let zone = self
                .within_bounds(
                    name,
                    until,
                    self.zone_through(&addresses, mode, false, "static name server", name, until),
                )
                .await?;
            return Ok(Discovery {
                zone,
                servers: servers.clone(),
                source,
                from_delegation: false,
            });
        }
        let ttl = self.config.ns_cache_ttl;
        if !ttl.is_zero()
            && let Some(zone) = self.cache.zone_of(name, ttl)
            && let Some(servers) = self.cache.get(&zone, ttl)
        {
            return Ok(Discovery {
                zone,
                servers,
                source,
                from_delegation: false,
            });
        }
        self.remembered_root_failure(name)?;
        let (zone, servers, origin, basis) = self
            .within_bounds(name, until, self.locate(name, until))
            .await?;
        // A list that came from the cache keeps the age it has there, and the zone of the
        // name is remembered no longer than that list: stamping either anew would let a flow
        // of new names keep one list alive past `ns_cache_ttl`. Neither is younger than the
        // remembered cuts the zone was found through.
        let listed = match origin {
            Origin::Cache(listed) => Some(earliest(listed, basis)),
            Origin::Discovered { cacheable: true } if !ttl.is_zero() => {
                Some(self.cache.put(&zone, servers.clone(), basis))
            }
            Origin::Discovered { .. } => None,
        };
        if let Some(listed) = listed
            && !ttl.is_zero()
        {
            self.cache.put_zone_of(name, &zone, listed);
        }
        Ok(Discovery {
            zone,
            servers,
            source,
            from_delegation: matches!(origin, Origin::Discovered { cacheable: false }),
        })
    }

    /// The zone whose servers answer `question` with authority, and its servers: the zone of
    /// [`authority_name`] of the question, found as by [`Engine::discovery_of`]. For every type
    /// but DS that is the zone of the question's name; for DS it is the zone of the name's
    /// parent, the parent side of a cut at the name (design section 8.13).
    pub(crate) async fn discovery_for(
        &self,
        question: &Question,
        until: Until,
    ) -> Result<Discovery, InspectorError> {
        let name = authority_name(question)?;
        self.discovery_of(&name, until).await
    }

    /// The zone of `name` and its servers, by the configured discovery other than a static
    /// list, with the flag of [`Engine::discover`]. Once the zone is known, a list of its
    /// servers that is in the cache is taken from there. The instant is that of
    /// [`Descent::basis`]; `None` through resolvers.
    async fn locate(
        &self,
        name: &DomainName,
        until: Until,
    ) -> Result<(DomainName, Vec<NameServer>, Origin, Option<Instant>), InspectorError> {
        let ttl = self.config.ns_cache_ttl;
        let cached = |zone: &DomainName| {
            if ttl.is_zero() {
                None
            } else {
                self.cache.get_stamped(zone, ttl)
            }
        };
        match &self.config.discovery {
            NsDiscovery::Iterative(roots) => {
                let mut descent = Descent::new(self, roots, until);
                let (zone, unanswered) = descent.enclosing(name).await?;
                if unanswered.is_none()
                    && let Some((listed, servers)) = cached(&zone)
                {
                    return Ok((zone, servers, Origin::Cache(listed), descent.basis()));
                }
                let (found, cacheable) = descent
                    .servers_of_zone(&zone, unanswered)
                    .await
                    .map_err(not_delegated_is_other)?;
                let servers = self.servers_of(&zone, found)?;
                Ok((
                    zone,
                    servers,
                    Origin::Discovered { cacheable },
                    descent.basis(),
                ))
            }
            NsDiscovery::Recursive | NsDiscovery::Static(_) => {
                let mode = Mode::Resolver { follow: false };
                let zone = self
                    .zone_through(&self.config.resolvers, mode, true, "resolver", name, until)
                    .await?;
                if let Some((listed, servers)) = cached(&zone) {
                    return Ok((zone, servers, Origin::Cache(listed), None));
                }
                let found = self.through_resolvers(&zone, until).await?;
                let servers = self.servers_of(&zone, found)?;
                Ok((zone, servers, Origin::Discovered { cacheable: true }, None))
            }
        }
    }

    /// The zone `name` belongs to, as `servers` name it: resolvers asked with recursion
    /// desired, or the servers of a static list asked as name servers.
    ///
    /// One question, `name SOA`, to the servers one at a time until one gives an answer that
    /// says something about the name ([`zone_hint`]). The name is the apex when it has a SOA
    /// record; otherwise the zone is the owner of the SOA in the authority section of the
    /// negative answer. Where the answer does not name the zone (the name is a CNAME, or the
    /// negative answer has no SOA), the same question is asked for the name one label up, at
    /// most [`MAX_ZONE_CLIMB`] times.
    async fn zone_through(
        &self,
        servers: &[SocketAddr],
        mode: Mode,
        recursion: bool,
        what: &str,
        name: &DomainName,
        until: Until,
    ) -> Result<DomainName, InspectorError> {
        let mut current = name.clone();
        for _ in 0..=MAX_ZONE_CLIMB {
            let ask = Ask {
                name: TargetName::from(&current).wire().to_vec(),
                rtype: TYPE_SOA,
                recursion,
            };
            let mut hint = None;
            let mut outcomes: Vec<String> = Vec::new();
            for server in servers {
                let (classified, reply) = self.ask_reply(*server, &ask, mode, until, false).await;
                match zone_hint(&classified.answer, reply.as_ref(), &ask.name) {
                    ZoneHint::Nothing(kind) => outcomes.push(format!("{server}: {kind}")),
                    said => {
                        hint = Some(said);
                        break;
                    }
                }
            }
            match hint {
                None => {
                    return Err(InspectorError::no_servers(
                        name,
                        &format!(
                            "no {what} answered the SOA question for {current}, which is how \
                             the zone of the name is found ({})",
                            outcomes.join(", ")
                        ),
                    ));
                }
                Some(ZoneHint::Apex) => return Ok(current),
                Some(ZoneHint::Zone(wire)) => {
                    return owner_name(&wire).ok_or_else(|| {
                        InspectorError::no_servers(
                            name,
                            "the SOA record of the answer is owned by a name that cannot be a \
                             zone",
                        )
                    });
                }
                Some(ZoneHint::Above | ZoneHint::Nothing(_)) => match current.parent() {
                    Some(parent) => current = parent,
                    None => break,
                },
            }
        }
        Err(InspectorError::no_servers(
            name,
            &format!(
                "no SOA record was found for the name or for the {MAX_ZONE_CLIMB} names above it"
            ),
        ))
    }

    /// Fails when the root was found unreachable less than
    /// [`root_unreachable_ttl`](super::InspectorConfig::root_unreachable_ttl) ago: the
    /// discovery from the root that is about to start would ask the same servers again.
    fn remembered_root_failure(&self, name: &DomainName) -> Result<(), InspectorError> {
        match self.remembered_root() {
            Some((age, detail, unlike)) => Err(InspectorError::remembered_root_unreachable(
                name, age, &detail, unlike,
            )),
            None => Ok(()),
        }
    }

    /// How long ago the root was found unreachable, what was said then and whether a root
    /// address answered unlike a root server, while the inspector remembers it: discovery from
    /// the root with a
    /// [`root_unreachable_ttl`](super::InspectorConfig::root_unreachable_ttl) above zero, and
    /// that time not yet passed since.
    pub(crate) fn remembered_root(&self) -> Option<(Duration, String, bool)> {
        let ttl = self.config.root_unreachable_ttl;
        if ttl.is_zero() || !matches!(self.config.discovery, NsDiscovery::Iterative(_)) {
            return None;
        }
        self.cache.root_unreachable(ttl)
    }

    /// Runs `discover`, the discovery for `name`, within the discovery timeout and `until`,
    /// and names the bound that ended it.
    async fn within_bounds<R>(
        &self,
        name: &DomainName,
        until: Until,
        discover: impl Future<Output = Result<R, InspectorError>>,
    ) -> Result<R, InspectorError> {
        // The discovery timeout, or the deadline of the call when that comes first. An instant
        // that cannot be represented is one the other bound ends first.
        let own = Instant::now().checked_add(self.config.discovery_timeout);
        let by_deadline = matches!((own, until), (Some(own), Some(at)) if at < own);
        let limit = if by_deadline { until } else { own.or(until) };
        // Under a stop the whole discovery is raced against it and abandoned when it fires, as
        // the bounds abandon it: nothing of it is cached (design section 8.15).
        let discover = async {
            stop::interruptible(at::DISCOVERY, discover)
                .await
                .unwrap_or_else(|stopped| Err(InspectorError::stopped_by(&stopped)))
        };
        let found = match limit {
            Some(at) => tokio::time::timeout_at(at, discover).await,
            None => tokio::time::timeout(self.config.discovery_timeout, discover).await,
        }
        .unwrap_or_else(|_| {
            Err(InspectorError::no_servers_because(
                name,
                DiscoveryFailure::TimedOut,
                if by_deadline {
                    CUT_BY_DEADLINE
                } else {
                    "discovery did not finish within the discovery timeout"
                },
            ))
        });
        // At the deadline the question under way ends first, as one without an answer, and
        // discovery then fails for want of that answer in the same instant. What ended the
        // discovery is the deadline all the same, and the error says so.
        match found {
            // A stop fired inside the poll of a step: the questions after it were not sent, and
            // the discovery failed for want of their answers. What ended it is the stop.
            Err(error @ InspectorError::NoNameServers { .. })
                if stop::first_observed().is_some() =>
            {
                Err(error.or_stopped())
            }
            Err(InspectorError::NoNameServers { .. })
                if until.is_some_and(|at| at <= Instant::now()) =>
            {
                Err(InspectorError::no_servers_because(
                    name,
                    DiscoveryFailure::TimedOut,
                    CUT_BY_DEADLINE,
                ))
            }
            other => other,
        }
    }

    /// The servers of `zone`, from the cache or discovered now, and whether the list is the
    /// delegation's instead of the zone's own NS set.
    async fn discover_cached(
        &self,
        zone: &DomainName,
        until: Until,
    ) -> Result<(Vec<NameServer>, bool), InspectorError> {
        let ttl = self.config.ns_cache_ttl;
        if !ttl.is_zero()
            && let Some(servers) = self.cache.get(zone, ttl)
        {
            return Ok((servers, false));
        }
        self.remembered_root_failure(zone)?;
        let (servers, cacheable, basis) = self
            .within_bounds(zone, until, self.discover(zone, until))
            .await?;
        if !ttl.is_zero() && cacheable {
            self.cache.put(zone, servers.clone(), basis);
        }
        // The one list that is not cached is the delegation's (design section 8.12, step 1).
        Ok((servers, !cacheable))
    }

    /// Steps 1 to 5 of design section 8.3: the NS names and their addresses, through the
    /// resolvers or from the root (design section 8.12), then the address policy. The flag
    /// says whether the list may be cached: not the list of a discovery from the root that
    /// had to take the delegation's NS names because no server of the zone answered for it.
    /// The instant is that of [`Descent::basis`]; `None` through resolvers.
    async fn discover(
        &self,
        zone: &DomainName,
        until: Until,
    ) -> Result<(Vec<NameServer>, bool, Option<Instant>), InspectorError> {
        let (found, cacheable, basis) = match &self.config.discovery {
            NsDiscovery::Iterative(roots) => Descent::new(self, roots, until).run(zone).await?,
            NsDiscovery::Recursive | NsDiscovery::Static(_) => {
                (self.through_resolvers(zone, until).await?, true, None)
            }
        };
        Ok((self.servers_of(zone, found)?, cacheable, basis))
    }

    /// Steps 1 to 3 through the resolvers: the NS names of the zone and the addresses of each.
    async fn through_resolvers(
        &self,
        zone: &DomainName,
        until: Until,
    ) -> Result<Vec<(TargetName, Vec<IpAddr>)>, InspectorError> {
        let names = self.ns_names(zone, until).await?;
        if names.len() > MAX_NS_NAMES {
            return Err(InspectorError::TooManyNameServers {
                zone: zone.clone(),
                count: names.len(),
            });
        }
        let mut lookups = stream::iter(names.into_iter().map(|name| async move {
            let addresses = self.addresses_of(zone, &name, until).await;
            (name, addresses)
        }))
        .buffered(ADDRESS_LOOKUPS_AT_ONCE);
        let mut found = Vec::new();
        while let Some((name, addresses)) = lookups.next().await {
            found.push((name, addresses?));
        }
        Ok(found)
    }

    /// Steps 4 and 5: every address of every NS name as a server, the ones that cannot be
    /// asked included.
    fn servers_of(
        &self,
        zone: &DomainName,
        found: Vec<(TargetName, Vec<IpAddr>)>,
    ) -> Result<Vec<NameServer>, InspectorError> {
        let allow_private = self.config.allow_private_addresses;
        let mut servers: Vec<NameServer> = Vec::new();
        let mut seen: HashSet<IpAddr> = HashSet::new();
        for (name, addresses) in found {
            // A server that cannot be asked is reported, never left out: leaving it out would
            // make success mean "some servers" (design section 8.3, step 5). Delegation data
            // is public and not secret (design section 8.10).
            if addresses.is_empty() {
                tracing::warn!(
                    target: TARGET,
                    zone = %zone,
                    ns = %name,
                    reason = NotAsked::NoAddress.as_str(),
                    "name server not asked"
                );
                servers.push(NameServer::unasked(Some(name), None, NotAsked::NoAddress));
                continue;
            }
            for ip in addresses {
                if !seen.insert(ip) {
                    continue;
                }
                let addr = SocketAddr::new(ip, DNS_PORT);
                match refusal(ip, allow_private) {
                    Some(reason) => {
                        tracing::warn!(
                            target: TARGET,
                            zone = %zone,
                            ns = %name,
                            address = %ip,
                            reason = reason.as_str(),
                            "name-server address refused"
                        );
                        servers.push(NameServer::unasked(
                            Some(name.clone()),
                            Some(addr),
                            NotAsked::AddressRefused(reason),
                        ));
                    }
                    None => servers.push(NameServer::new(Some(name.clone()), addr)),
                }
            }
        }
        if servers.len() > self.config.max_servers {
            return Err(InspectorError::TooManyNameServers {
                zone: zone.clone(),
                count: servers.len(),
            });
        }
        Ok(servers)
    }

    /// Step 1: the NS names of the first resolver whose answer holds an NS rrset owned by the
    /// zone itself. Resolvers are asked one at a time.
    async fn ns_names(
        &self,
        zone: &DomainName,
        until: Until,
    ) -> Result<Vec<TargetName>, InspectorError> {
        let ask = Ask {
            name: TargetName::from(zone).wire().to_vec(),
            rtype: RecordType::NS.code().unwrap_or(2),
            recursion: true,
        };
        let mut outcomes: Vec<String> = Vec::new();
        for resolver in &self.config.resolvers {
            // Not following CNAMEs: only NS records owned by the zone itself count.
            let answer = self
                .ask(*resolver, &ask, Mode::Resolver { follow: false }, until)
                .await;
            if let Answer::Records { records, .. } = &answer {
                // Every NS value must be readable: dropping one would shorten the list. An
                // answer with an unreadable value is unusable, like a failure.
                let names: Result<Vec<TargetName>, _> = records
                    .iter()
                    .map(|data| TargetName::parse(data.as_str()))
                    .collect();
                match names {
                    Ok(names) if !names.is_empty() => return Ok(names),
                    Ok(_) => {}
                    Err(_) => {
                        outcomes.push(format!("{resolver}: unreadable NS value"));
                        continue;
                    }
                }
            }
            outcomes.push(format!("{resolver}: {}", answer.kind()));
        }
        Err(InspectorError::no_servers(
            zone,
            &format!(
                "no resolver returned an NS set for the zone ({})",
                outcomes.join(", ")
            ),
        ))
    }

    /// Step 3 for one NS name: its addresses per configured family, each family from the first
    /// resolver that answers (a negative answer counts as an answer). When no resolver answers
    /// for a family, or an answer holds an unreadable address, the addresses of the name are
    /// not established and the result is an error, never a shorter list.
    async fn addresses_of(
        &self,
        zone: &DomainName,
        name: &TargetName,
        until: Until,
    ) -> Result<Vec<IpAddr>, InspectorError> {
        let families = self.config.ip_families;
        let mut types: Vec<RecordType> = Vec::with_capacity(2);
        if families.wants_v4() {
            types.push(RecordType::A);
        }
        if families.wants_v6() {
            types.push(RecordType::AAAA);
        }
        let mut out: Vec<IpAddr> = Vec::new();
        for rtype in types {
            let ask = Ask {
                name: name.wire().to_vec(),
                rtype: rtype.code().unwrap_or(1),
                recursion: true,
            };
            let mut answered = false;
            let mut outcomes: Vec<String> = Vec::new();
            for resolver in &self.config.resolvers {
                match self
                    .ask(*resolver, &ask, Mode::Resolver { follow: true }, until)
                    .await
                {
                    Answer::Records { records, .. } => {
                        if records.len() > MAX_ADDRESSES_PER_NAME {
                            return Err(InspectorError::TooManyNameServers {
                                zone: zone.clone(),
                                count: records.len(),
                            });
                        }
                        for data in &records {
                            let ip = data.as_str().parse::<IpAddr>().map_err(|_| {
                                InspectorError::no_servers(
                                    zone,
                                    &format!(
                                        "{resolver} returned an unreadable {rtype} value for {name}"
                                    ),
                                )
                            })?;
                            out.push(ip);
                        }
                        answered = true;
                        break;
                    }
                    Answer::NoData | Answer::NxDomain => {
                        answered = true;
                        break;
                    }
                    other => outcomes.push(format!("{resolver}: {}", other.kind())),
                }
            }
            if !answered {
                return Err(InspectorError::no_servers(
                    zone,
                    &format!(
                        "no resolver answered the {rtype} question for name server {name} ({})",
                        outcomes.join(", ")
                    ),
                ));
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::inspector::IpFamilies;
    use crate::inspector::exchange::Failure;
    use crate::inspector::testing::{
        Behavior, Fake, addr, config_with, negative, nodata, nxdomain, ok, rec, reply, soa,
    };

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn engine(config: InspectorConfig) -> Engine<Fake> {
        Engine::new(config, Fake::default()).unwrap()
    }

    use crate::inspector::InspectorConfig;

    fn ns_set(fake: &Fake, resolver: SocketAddr, names: &[&str]) {
        let records = names
            .iter()
            .map(|name| rec("example.org", RecordType::NS, 300, name))
            .collect();
        fake.reply(resolver, "example.org", RecordType::NS, ok(records));
    }

    fn a(fake: &Fake, resolver: SocketAddr, name: &str, addresses: &[&str]) {
        let records = addresses
            .iter()
            .map(|ip| rec(name, RecordType::A, 300, ip))
            .collect();
        fake.reply(resolver, name, RecordType::A, ok(records));
    }

    #[test]
    fn the_address_filter_follows_the_design() {
        let refused = |text: &str, allow: bool| {
            refusal(text.parse().unwrap(), allow).map(AddressRefusal::as_str)
        };
        for (ip, reason) in [
            ("0.0.0.0", "unspecified"),
            ("0.1.2.3", "unspecified"),
            ("127.0.0.1", "loopback"),
            ("169.254.1.1", "link-local"),
            ("224.0.0.1", "multicast"),
            ("255.255.255.255", "broadcast or reserved"),
            ("::", "unspecified"),
            ("::1", "loopback"),
            ("fe80::1", "link-local"),
            ("ff02::1", "multicast"),
            ("::ffff:127.0.0.1", "IPv4-mapped"),
            ("::ffff:169.254.0.1", "IPv4-mapped"),
            ("::ffff:10.0.0.1", "IPv4-mapped"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), Some(reason), "{ip} with private allowed");
        }
        for (ip, reason) in [
            ("10.1.2.3", "private"),
            ("172.16.0.1", "private"),
            ("192.168.1.1", "private"),
            ("100.64.0.1", "shared address space"),
            ("100.127.255.255", "shared address space"),
            ("fd00::1", "unique-local"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), None, "{ip} with private allowed");
        }
        for ip in ["192.0.2.1", "100.128.0.1", "8.8.8.8", "2001:db8::1"] {
            assert_eq!(refused(ip, false), None, "{ip}");
        }
    }

    #[test]
    fn the_address_filter_covers_the_special_purpose_registries() {
        let refused = |text: &str, allow: bool| {
            refusal(text.parse().unwrap(), allow).map(AddressRefusal::as_str)
        };
        // Refused whatever the option says.
        for (ip, reason) in [
            ("192.0.0.1", "IETF protocol assignment"),
            ("192.0.0.8", "IETF protocol assignment"),
            ("192.0.0.11", "IETF protocol assignment"),
            ("192.0.0.170", "IETF protocol assignment"),
            ("192.88.99.1", "deprecated 6to4 relay anycast"),
            ("198.18.0.1", "benchmarking"),
            ("198.19.255.255", "benchmarking"),
            ("100::1", "not global unicast"),
            ("100:0:0:1::1", "not global unicast"),
            ("5f00::1", "not global unicast"),
            ("4000::1", "not global unicast"),
            ("::ffff:0:808:808", "not global unicast"),
            ("2001:2::1", "benchmarking"),
            ("2001:10::1", "IETF protocol assignment"),
            ("2001:100::1", "IETF protocol assignment"),
            // IPv4 embedded in IPv6: the IPv4 rules apply to the embedded address.
            ("::127.0.0.1", "IPv4-compatible"),
            ("::169.254.0.1", "IPv4-compatible"),
            ("::2", "IPv4-compatible"),
            ("::10.0.0.1", "IPv4-compatible"),
            ("64:ff9b::127.0.0.1", "loopback"),
            ("64:ff9b::224.0.0.1", "multicast"),
            ("64:ff9b::198.18.0.1", "benchmarking"),
            ("2002:7f00:1::", "loopback"),
            ("2002:a9fe:101::1", "link-local"),
            ("2002:c000:1::", "IETF protocol assignment"),
            ("::ffff:198.18.0.1", "IPv4-mapped"),
            ("::ffff:192.0.0.8", "IPv4-mapped"),
            // Teredo: server 127.0.0.1, or client 127.0.0.1 (stored inverted).
            ("2001:0:7f00:1::808:808", "loopback"),
            ("2001:0:808:808::80ff:fffe", "loopback"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), Some(reason), "{ip} with private allowed");
        }
        // Refused unless private addresses are allowed, embedded forms included.
        for (ip, reason) in [
            ("fec0::1", "site-local"),
            ("fc00::1", "unique-local"),
            ("64:ff9b:1::1", "local-use translation"),
            ("64:ff9b::10.0.0.1", "private"),
            ("64:ff9b::100.64.0.1", "shared address space"),
            ("2002:c0a8:101::1", "private"),
            ("2001:0:808:808::f5ff:fffe", "private"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), None, "{ip} with private allowed");
        }
        // Globally reachable, or documentation (routed nowhere).
        for ip in [
            "64:ff9b::8.8.8.8",
            "2002:808:808::1",
            "2001:0:808:808::f7f7:f7f7",
            // Teredo with flags 0 and the obfuscated port `0x5efe`: the stored client address
            // (`192.168.1.1`, `127.0.0.1`) is inverted, so the clients are `63.87.254.254` and
            // `128.255.255.254`; read as ISATAP, the raw tail would be private or loopback.
            "2001:0:808:808:0:5efe:c0a8:101",
            "2001:0:808:808:0:5efe:7f00:1",
            "2001:1::1",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:30::1",
            "2620:4f:8000::1",
            "2a00:1450::1",
            "3fff::1",
            "198.51.100.1",
            "203.0.113.1",
            "198.20.0.1",
            "192.0.1.1",
            "192.0.0.9",
            "192.0.0.10",
        ] {
            assert_eq!(refused(ip, false), None, "{ip}");
        }
    }

    /// The cases of the sixth review: the IANA entries read wrongly before, the boundaries of
    /// `240.0.0.0/4` and of the `2001::/23` entries, the IPv4-mapped and IPv4-compatible forms
    /// of a global address, ISATAP, and the documentation blocks.
    #[test]
    fn the_address_filter_follows_the_registries_at_their_boundaries() {
        let refused = |text: &str, allow: bool| {
            refusal(text.parse().unwrap(), allow).map(AddressRefusal::as_str)
        };
        for (ip, reason) in [
            // 240.0.0.0/4 whole, not only its top.
            ("240.0.0.0", "broadcast or reserved"),
            ("240.0.0.1", "broadcast or reserved"),
            ("250.1.2.3", "broadcast or reserved"),
            ("255.255.255.254", "broadcast or reserved"),
            ("239.255.255.255", "multicast"),
            // A global IPv4 address written as IPv6 is not an IPv6 destination.
            ("::ffff:8.8.8.8", "IPv4-mapped"),
            ("::8.8.8.8", "IPv4-compatible"),
            // 2001::/23 around its entries.
            ("2001:1::", "IETF protocol assignment"),
            ("2001:1::4", "IETF protocol assignment"),
            ("2001:1::1:1", "IETF protocol assignment"),
            ("2001:1:1::1", "IETF protocol assignment"),
            ("2001:2::ffff", "benchmarking"),
            ("2001:2:0:ffff::1", "benchmarking"),
            ("2001:2:1::1", "IETF protocol assignment"),
            ("2001:4::1", "IETF protocol assignment"),
            ("2001:4:113::1", "IETF protocol assignment"),
            ("2001:5::1", "IETF protocol assignment"),
            ("2001:10::1", "IETF protocol assignment"),
            ("2001:1f:ffff::1", "IETF protocol assignment"),
            ("2001:40::1", "IETF protocol assignment"),
            ("2001:1ff:ffff::1", "IETF protocol assignment"),
            // Next to the translation prefixes.
            ("64:ff9b:2::1", "not global unicast"),
            ("64:ff9b::1:0:808:808", "not global unicast"),
            // ISATAP: the embedded IPv4 address decides, both forms of the identifier.
            ("2a00:1450::5efe:7f00:1", "loopback"),
            ("2a00:1450::200:5efe:a9fe:101", "link-local"),
            ("2002:808:808::5efe:7f00:1", "loopback"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), Some(reason), "{ip} with private allowed");
        }
        for (ip, reason) in [
            ("64:ff9b:1::1", "local-use translation"),
            ("64:ff9b:1:ffff::1", "local-use translation"),
            ("2a00:1450::5efe:a00:1", "private"),
        ] {
            assert_eq!(refused(ip, false), Some(reason), "{ip}");
            assert_eq!(refused(ip, true), None, "{ip} with private allowed");
        }
        for ip in [
            // Globally reachable per the registries.
            "192.0.0.9",
            "192.0.0.10",
            "2001:1::2",
            "2001:3:ffff::1",
            "2001:4:112:ffff::1",
            "2001:20::1",
            "2001:2f:ffff::1",
            "2001:3f:ffff::1",
            "2001:200::1",
            "2a00:1450::5efe:808:808",
            "2a00:1450::200:5efe:808:808",
            "2a00:1450::1:5efe:7f00:1",
            // Documentation, accepted on purpose.
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "2001:db8::1",
            "3fff::1",
            "3fff:fff::1",
        ] {
            assert_eq!(refused(ip, false), None, "{ip}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_resolver_with_an_ns_set_owned_by_the_zone_wins() {
        let (r1, r2, r3) = (addr(1), addr(2), addr(3));
        let e = engine(config_with(vec![r1, r2, r3]));
        e.transport
            .on(r1, "example.org", RecordType::NS, Behavior::Hang);
        // An NS set owned by another name does not count.
        e.transport.reply(
            r2,
            "example.org",
            RecordType::NS,
            ok(vec![rec(
                "evil.example",
                RecordType::NS,
                300,
                "ns.evil.example.",
            )]),
        );
        ns_set(&e.transport, r3, &["ns1.example.net.", "ns2.example.net."]);
        for resolver in [r1, r2, r3] {
            a(&e.transport, resolver, "ns1.example.net", &["192.0.2.53"]);
            a(
                &e.transport,
                resolver,
                "ns2.example.net",
                &["198.51.100.53"],
            );
        }
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                NameServer::new(
                    Some(TargetName::parse("ns1.example.net.").unwrap()),
                    "192.0.2.53:53".parse().unwrap()
                ),
                NameServer::new(
                    Some(TargetName::parse("ns2.example.net.").unwrap()),
                    "198.51.100.53:53".parse().unwrap()
                ),
            ]
        );
        // Resolvers are asked one at a time for NS; address lookups use the first resolver
        // that answers.
        assert_eq!(e.transport.calls_of(RecordType::NS), 3);
        assert_eq!(e.transport.calls_of(RecordType::A), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn no_ns_set_from_any_resolver_is_no_name_servers() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(config_with(vec![r1, r2]));
        e.transport
            .reply(r1, "example.org", RecordType::NS, nxdomain());
        e.transport
            .reply(r2, "example.org", RecordType::NS, nodata());
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { detail, .. } if detail.contains("nxdomain") && detail.contains("nodata")),
            "{err:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn more_than_sixteen_ns_names_fail_before_any_address_lookup() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        let names: Vec<String> = (0..17).map(|i| format!("ns{i}.example.net.")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        ns_set(&e.transport, r1, &refs);
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(matches!(
            err,
            InspectorError::TooManyNameServers { count: 17, .. }
        ));
        assert_eq!(e.transport.calls_of(RecordType::A), 0);
        // Exactly sixteen is accepted.
        let e = engine(config_with(vec![r1]));
        ns_set(&e.transport, r1, &refs[..16]);
        for name in &refs[..16] {
            a(&e.transport, r1, name, &["192.0.2.1"]);
        }
        // All sixteen names share one address: one server.
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn more_than_eight_addresses_per_name_is_too_many() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        ns_set(&e.transport, r1, &["ns.example.net."]);
        let ips: Vec<String> = (1..=9).map(|i| format!("192.0.2.{i}")).collect();
        let refs: Vec<&str> = ips.iter().map(String::as_str).collect();
        a(&e.transport, r1, "ns.example.net", &refs);
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(matches!(
            err,
            InspectorError::TooManyNameServers { count: 9, .. }
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn more_servers_than_max_servers_is_an_error_not_a_truncated_list() {
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        config.max_servers = 3;
        let e = engine(config);
        ns_set(&e.transport, r1, &["a.example.net.", "b.example.net."]);
        a(
            &e.transport,
            r1,
            "a.example.net",
            &["192.0.2.1", "192.0.2.2"],
        );
        a(
            &e.transport,
            r1,
            "b.example.net",
            &["192.0.2.3", "192.0.2.4"],
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(matches!(
            err,
            InspectorError::TooManyNameServers { count: 4, .. }
        ));
    }

    fn ns(name: &str) -> Option<TargetName> {
        Some(TargetName::parse(name).unwrap())
    }

    fn sock(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn refused_row(name: &str, ip: &str, reason: AddressRefusal) -> NameServer {
        NameServer::unasked(ns(name), Some(sock(ip)), NotAsked::AddressRefused(reason))
    }

    #[tokio::test(start_paused = true)]
    async fn refused_addresses_are_reported_as_rows_and_private_ones_need_the_option() {
        let r1 = addr(1);
        let setup = |allow: bool| {
            let mut config = config_with(vec![r1]);
            config.allow_private_addresses = allow;
            let e = engine(config);
            ns_set(&e.transport, r1, &["a.example.net.", "b.example.net."]);
            a(
                &e.transport,
                r1,
                "a.example.net",
                &["127.0.0.1", "10.0.0.1"],
            );
            a(
                &e.transport,
                r1,
                "b.example.net",
                &["169.254.0.1", "192.0.2.7"],
            );
            e
        };
        // Without the option no address of a.example.net can be asked, and b.example.net keeps
        // one: every refused address is a row with its reason, nothing is left out, and the
        // complete list is cached.
        let e = setup(false);
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                refused_row("a.example.net.", "10.0.0.1:53", AddressRefusal::Private),
                refused_row("a.example.net.", "127.0.0.1:53", AddressRefusal::Loopback),
                refused_row(
                    "b.example.net.",
                    "169.254.0.1:53",
                    AddressRefusal::LinkLocal
                ),
                NameServer::new(ns("b.example.net."), sock("192.0.2.7:53")),
            ]
        );
        assert_eq!(e.cache.len(), 1);
        let asked: Vec<SocketAddr> = servers.iter().filter_map(NameServer::query_addr).collect();
        assert_eq!(asked, vec![sock("192.0.2.7:53")]);

        // With the option the private address is asked; loopback and link-local stay refused.
        let servers = setup(true).name_servers(&zone()).await.unwrap();
        let asked: Vec<SocketAddr> = servers.iter().filter_map(NameServer::query_addr).collect();
        assert_eq!(asked, vec![sock("10.0.0.1:53"), sock("192.0.2.7:53")]);
        assert_eq!(servers.len(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn an_ns_name_no_resolver_answers_for_fails_the_discovery_and_is_not_cached() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(config_with(vec![r1, r2]));
        ns_set(&e.transport, r1, &["ns1.example.net.", "ns2.example.net."]);
        a(&e.transport, r1, "ns1.example.net", &["192.0.2.1"]);
        // Every resolver fails for ns2's address, once.
        for (resolver, failure) in [(r1, Err(Failure::Timeout)), (r2, servfail())] {
            e.transport.on(
                resolver,
                "ns2.example.net",
                RecordType::A,
                Behavior::Seq(vec![
                    failure,
                    ok(vec![rec(
                        "ns2.example.net",
                        RecordType::A,
                        300,
                        "198.51.100.2",
                    )]),
                ]),
            );
        }
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { detail, .. }
                if detail.contains("ns2.example.net.") && detail.contains("no resolver answered")),
            "{err:?}"
        );
        assert_eq!(e.cache.len(), 0, "nothing partial is cached");
        // The next call discovers again and gets the whole list.
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(e.transport.calls_of(RecordType::NS), 2);
    }

    /// A resolver that answers the address question with a referral did not recurse: its
    /// answer is not taken for "no address", the next resolver is asked, and its address is
    /// used.
    #[tokio::test(start_paused = true)]
    async fn a_referral_from_a_resolver_is_not_an_answer_that_there_is_no_address() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(config_with(vec![r1, r2]));
        ns_set(&e.transport, r1, &["ns1.example.net."]);
        let mut referral = reply(0, false, Vec::new());
        referral.referral = true;
        e.transport
            .reply(r1, "ns1.example.net", RecordType::A, Ok(referral));
        a(&e.transport, r2, "ns1.example.net", &["192.0.2.1"]);
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![NameServer::new(
                ns("ns1.example.net."),
                sock("192.0.2.1:53")
            )]
        );
    }

    fn servfail() -> Result<crate::inspector::exchange::Reply, Failure> {
        Ok(reply(2, false, Vec::new()))
    }

    #[tokio::test(start_paused = true)]
    async fn an_ns_name_without_an_address_in_the_families_is_a_row_not_asked() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        ns_set(
            &e.transport,
            r1,
            &[
                "dangling.example.net.",
                "ns1.example.net.",
                "v6only.example.net.",
            ],
        );
        a(&e.transport, r1, "ns1.example.net", &["192.0.2.1"]);
        e.transport
            .reply(r1, "v6only.example.net", RecordType::A, nodata());
        // NXDOMAIN is an answer too: the name has no address, the lookup did not fail.
        e.transport
            .reply(r1, "dangling.example.net", RecordType::A, nxdomain());
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                NameServer::unasked(ns("dangling.example.net."), None, NotAsked::NoAddress),
                NameServer::new(ns("ns1.example.net."), sock("192.0.2.1:53")),
                NameServer::unasked(ns("v6only.example.net."), None, NotAsked::NoAddress),
            ]
        );
        // A complete answer: cached.
        assert_eq!(e.cache.len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_zone_whose_servers_all_cannot_be_asked_is_still_a_list() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        ns_set(&e.transport, r1, &["a.example.net.", "b.example.net."]);
        a(&e.transport, r1, "a.example.net", &["127.0.0.1"]);
        e.transport
            .reply(r1, "b.example.net", RecordType::A, nodata());
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(
            servers,
            vec![
                refused_row("a.example.net.", "127.0.0.1:53", AddressRefusal::Loopback),
                NameServer::unasked(ns("b.example.net."), None, NotAsked::NoAddress),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn rows_not_asked_count_toward_max_servers() {
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        config.max_servers = 2;
        let e = engine(config);
        ns_set(
            &e.transport,
            r1,
            &["a.example.net.", "b.example.net.", "c.example.net."],
        );
        a(&e.transport, r1, "a.example.net", &["192.0.2.1"]);
        a(&e.transport, r1, "b.example.net", &["127.0.0.1"]);
        e.transport
            .reply(r1, "c.example.net", RecordType::A, nodata());
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(
            matches!(err, InspectorError::TooManyNameServers { count: 3, .. }),
            "{err:?}"
        );
        assert_eq!(e.cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn unreadable_values_never_shorten_the_list() {
        use crate::record::RecordData;
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(config_with(vec![r1, r2]));
        // r1's NS set holds one unreadable value: the whole answer is unusable.
        let mut bad = rec("example.org", RecordType::NS, 300, "ns1.example.net.");
        bad.data = Ok(RecordData::non_canonical("not a..name"));
        e.transport.reply(
            r1,
            "example.org",
            RecordType::NS,
            ok(vec![
                rec("example.org", RecordType::NS, 300, "ns1.example.net."),
                bad,
            ]),
        );
        ns_set(&e.transport, r2, &["ns1.example.net.", "ns2.example.net."]);
        a(&e.transport, r1, "ns1.example.net", &["192.0.2.1"]);
        a(&e.transport, r1, "ns2.example.net", &["192.0.2.2"]);
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 2);

        // An unreadable address is an error, not a dropped address.
        let e = engine(config_with(vec![r1]));
        ns_set(&e.transport, r1, &["ns1.example.net."]);
        let mut bad = rec("ns1.example.net", RecordType::A, 300, "192.0.2.1");
        bad.data = Ok(RecordData::non_canonical("not-an-address"));
        e.transport.reply(
            r1,
            "ns1.example.net",
            RecordType::A,
            ok(vec![
                rec("ns1.example.net", RecordType::A, 300, "192.0.2.1"),
                bad,
            ]),
        );
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { detail, .. } if detail.contains("unreadable")),
            "{err:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn address_families_follow_the_configuration() {
        let r1 = addr(1);
        let mut config = config_with(vec![r1]);
        config.ip_families = IpFamilies::Both;
        let e = engine(config);
        ns_set(&e.transport, r1, &["ns.example.net."]);
        a(&e.transport, r1, "ns.example.net", &["192.0.2.1"]);
        e.transport.reply(
            r1,
            "ns.example.net",
            RecordType::AAAA,
            ok(vec![rec(
                "ns.example.net",
                RecordType::AAAA,
                60,
                "2001:db8::1",
            )]),
        );
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[1].addr, Some("[2001:db8::1]:53".parse().unwrap()));

        let mut config = config_with(vec![r1]);
        config.ip_families = IpFamilies::V6;
        let e = engine(config);
        ns_set(&e.transport, r1, &["ns.example.net."]);
        e.transport.reply(
            r1,
            "ns.example.net",
            RecordType::AAAA,
            ok(vec![rec(
                "ns.example.net",
                RecordType::AAAA,
                60,
                "2001:db8::1",
            )]),
        );
        assert_eq!(e.name_servers(&zone()).await.unwrap().len(), 1);
        assert_eq!(e.transport.calls_of(RecordType::A), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn at_most_eight_address_lookups_run_at_once() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        let names: Vec<String> = (0..16).map(|i| format!("ns{i}.example.net.")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        ns_set(&e.transport, r1, &refs);
        for (i, name) in refs.iter().enumerate() {
            a(&e.transport, r1, name, &[&format!("192.0.2.{}", i + 1)]);
        }
        *e.transport.delay.lock().unwrap() = Duration::from_millis(500);
        let servers = e.name_servers(&zone()).await.unwrap();
        assert_eq!(servers.len(), 16);
        assert_eq!(
            e.transport.peak.load(Ordering::SeqCst),
            ADDRESS_LOOKUPS_AT_ONCE
        );
    }

    #[tokio::test(start_paused = true)]
    async fn discovery_is_bounded_by_the_discovery_timeout() {
        // Four resolvers, so that one name's lookups (4 x 3 s) outlast the 10 s deadline: a
        // name whose resolvers all fail is an error of its own (design 8.3).
        let resolvers = vec![addr(1), addr(2), addr(3), addr(4)];
        let e = engine(config_with(resolvers.clone()));
        let names: Vec<String> = (0..16).map(|i| format!("ns{i}.example.net.")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        ns_set(&e.transport, addr(1), &refs);
        for resolver in &resolvers {
            for name in &refs {
                e.transport
                    .on(*resolver, name, RecordType::A, Behavior::Hang);
            }
        }
        let started = Instant::now();
        let err = e.name_servers(&zone()).await.unwrap_err();
        assert_eq!(started.elapsed(), Duration::from_secs(10));
        assert!(
            matches!(&err, InspectorError::NoNameServers { detail, .. } if detail.contains("timeout")),
            "{err:?}"
        );
        // Every hanging lookup is cut at the 3 s query timeout: the first eight names are at
        // their fourth resolver (started at 9 s) when the deadline passes; the second eight
        // have not started.
        assert_eq!(e.transport.calls_of(RecordType::A), 8 * 4);
    }

    #[tokio::test(start_paused = true)]
    async fn results_are_cached_failures_are_not() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        e.transport.on(
            r1,
            "example.org",
            RecordType::NS,
            Behavior::Seq(vec![
                Err(Failure::Timeout),
                ok(vec![rec(
                    "example.org",
                    RecordType::NS,
                    300,
                    "ns.example.net.",
                )]),
            ]),
        );
        a(&e.transport, r1, "ns.example.net", &["192.0.2.1"]);
        assert!(e.name_servers(&zone()).await.is_err());
        assert_eq!(e.cache.len(), 0);
        assert!(e.name_servers(&zone()).await.is_ok());
        let calls = e.transport.total_calls();
        assert!(e.name_servers(&zone()).await.is_ok());
        assert_eq!(e.transport.total_calls(), calls, "served from the cache");
        tokio::time::advance(Duration::from_secs(301)).await;
        assert!(e.name_servers(&zone()).await.is_ok());
        assert_eq!(
            e.transport.total_calls(),
            calls + 2,
            "expired after the TTL"
        );

        let mut config = config_with(vec![r1]);
        config.ns_cache_ttl = Duration::ZERO;
        let e = engine(config);
        ns_set(&e.transport, r1, &["ns.example.net."]);
        a(&e.transport, r1, "ns.example.net", &["192.0.2.1"]);
        e.name_servers(&zone()).await.unwrap();
        e.name_servers(&zone()).await.unwrap();
        assert_eq!(e.transport.total_calls(), 4);
        assert_eq!(e.cache.len(), 0);
    }

    #[test]
    fn the_cache_holds_at_most_256_zones_and_evicts_the_oldest() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let cache = NsCache::default();
            let ttl = Duration::from_secs(3600);
            for i in 0..=MAX_CACHED_ZONES {
                let zone = DomainName::parse(&format!("z{i}.example")).unwrap();
                cache.put(&zone, Vec::new(), None);
                tokio::time::advance(Duration::from_millis(1)).await;
            }
            assert_eq!(cache.len(), MAX_CACHED_ZONES);
            let first = DomainName::parse("z0.example").unwrap();
            assert!(cache.get(&first, ttl).is_none());
            let last = DomainName::parse(&format!("z{MAX_CACHED_ZONES}.example")).unwrap();
            assert!(cache.get(&last, ttl).is_some());
        });
    }

    #[tokio::test(start_paused = true)]
    async fn a_static_list_is_used_as_given() {
        let server = NameServer::new(None, "127.0.0.1:5353".parse().unwrap());
        let mut config = config_with(Vec::new());
        config.discovery = NsDiscovery::Static(vec![server.clone()]);
        let e = engine(config);
        assert_eq!(e.name_servers(&zone()).await.unwrap(), vec![server]);
        assert_eq!(e.transport.total_calls(), 0);
        let _ = reply(0, true, Vec::new());
    }

    // -----------------------------------------------------------------------------------------
    // The zone of a name (design section 8.13)

    fn name(text: &str) -> DomainName {
        DomainName::parse(text).unwrap()
    }

    /// `example.org` with one name server, as the resolver gives it.
    fn delegated(e: &Engine<Fake>, resolver: SocketAddr) {
        ns_set(&e.transport, resolver, &["ns1.example.net."]);
        a(&e.transport, resolver, "ns1.example.net", &["192.0.2.53"]);
    }

    #[tokio::test(start_paused = true)]
    async fn through_resolvers_the_zone_of_a_name_is_read_from_the_soa_of_the_answer() {
        let r1 = addr(1);
        for (asked, answer) in [
            ("example.org", Ok(reply(0, false, vec![soa("example.org")]))),
            ("www.example.org", negative("example.org", true, false)),
            ("nope.example.org", negative("example.org", false, false)),
            ("a.b.example.org", negative("example.org", false, false)),
        ] {
            let e = engine(config_with(vec![r1]));
            delegated(&e, r1);
            e.transport.reply(r1, asked, RecordType::SOA, answer);
            let found = e.discovery_of(&name(asked), None).await.unwrap();
            assert_eq!(found.zone(), &zone(), "{asked}");
            assert_eq!(found.source(), NsSource::Recursive);
            assert_eq!(
                found.servers(),
                [NameServer::new(
                    ns("ns1.example.net."),
                    sock("192.0.2.53:53")
                )],
                "{asked}"
            );
            // One question for the zone, whatever the depth of the name, then the discovery.
            assert_eq!(e.transport.calls_of(RecordType::SOA), 1, "{asked}");
            assert_eq!(e.transport.total_calls(), 3, "{asked}");
            let calls = e.transport.calls.lock().unwrap().clone();
            assert!(calls.iter().all(|(_, ask)| ask.recursion), "{calls:?}");
            // Cached: the name and the zone ask nothing more.
            e.discovery_of(&name(asked), None).await.unwrap();
            e.discovery(&zone(), None).await.unwrap();
            assert_eq!(e.transport.total_calls(), 3, "{asked}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn through_resolvers_a_name_under_a_child_zone_belongs_to_the_child() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        e.transport.reply(
            r1,
            "www.sub.example.org",
            RecordType::SOA,
            negative("sub.example.org", true, false),
        );
        e.transport.reply(
            r1,
            "sub.example.org",
            RecordType::NS,
            ok(vec![rec(
                "sub.example.org",
                RecordType::NS,
                300,
                "ns.sub.example.org.",
            )]),
        );
        a(&e.transport, r1, "ns.sub.example.org", &["192.0.2.54"]);
        let found = e
            .discovery_of(&name("www.sub.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &name("sub.example.org"));
        assert_eq!(
            found.servers(),
            [NameServer::new(
                ns("ns.sub.example.org."),
                sock("192.0.2.54:53")
            )]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_names_no_zone_moves_the_question_one_label_up() {
        let r1 = addr(1);
        // A CNAME: the resolver followed it, and the SOA in its answer is the target's zone.
        let e = engine(config_with(vec![r1]));
        delegated(&e, r1);
        let mut alias = reply(
            0,
            false,
            vec![rec(
                "alias.example.org",
                RecordType::CNAME,
                60,
                "x.example.net.",
            )],
        );
        alias
            .soa
            .push(crate::inspector::testing::wire("example.net"));
        e.transport
            .reply(r1, "alias.example.org", RecordType::SOA, Ok(alias));
        e.transport.reply(
            r1,
            "example.org",
            RecordType::SOA,
            Ok(reply(0, false, vec![soa("example.org")])),
        );
        let found = e
            .discovery_of(&name("alias.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(e.transport.calls_of(RecordType::SOA), 2);

        // A resolver that leaves the SOA out of its negative answers: one question per label
        // up to the apex, and no further than eight labels up.
        let e = engine(config_with(vec![r1]));
        delegated(&e, r1);
        for asked in ["a.b.example.org", "b.example.org"] {
            e.transport
                .reply(r1, asked, RecordType::SOA, Ok(reply(3, false, Vec::new())));
        }
        e.transport.reply(
            r1,
            "example.org",
            RecordType::SOA,
            Ok(reply(0, false, vec![soa("example.org")])),
        );
        let found = e
            .discovery_of(&name("a.b.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(e.transport.calls_of(RecordType::SOA), 3);

        let e = engine(config_with(vec![r1]));
        let deep = "l1.l2.l3.l4.l5.l6.l7.l8.l9.l10.example.org";
        let mut current = name(deep);
        for _ in 0..=MAX_ZONE_CLIMB {
            e.transport.reply(
                r1,
                current.as_str(),
                RecordType::SOA,
                Ok(reply(3, false, Vec::new())),
            );
            current = current.parent().unwrap();
        }
        let err = e.discovery_of(&name(deep), None).await.unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { cause: DiscoveryFailure::Other, detail, .. }
                if detail.contains("no SOA record was found")),
            "{err:?}"
        );
        assert_eq!(e.transport.total_calls(), MAX_ZONE_CLIMB + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn the_search_for_a_zone_moves_on_to_the_next_resolver_and_fails_when_none_answers() {
        let (r1, r2) = (addr(1), addr(2));
        let e = engine(config_with(vec![r1, r2]));
        delegated(&e, r1);
        e.transport.reply(
            r1,
            "www.example.org",
            RecordType::SOA,
            Ok(reply(2, false, Vec::new())),
        );
        e.transport.reply(
            r2,
            "www.example.org",
            RecordType::SOA,
            negative("example.org", true, false),
        );
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());

        let e = engine(config_with(vec![r1, r2]));
        e.transport.reply(
            r1,
            "www.example.org",
            RecordType::SOA,
            Ok(reply(2, false, Vec::new())),
        );
        e.transport
            .on(r2, "www.example.org", RecordType::SOA, Behavior::Hang);
        let err = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { zone, detail, .. }
                if *zone == name("www.example.org")
                    && detail.contains("servfail")
                    && detail.contains("timeout")),
            "{err:?}"
        );
        assert!(err.is_retryable());
        assert_eq!(e.cache.len(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_static_list_its_servers_name_the_zone_and_are_its_servers() {
        let (s1, s2, r1) = (addr(1), addr(2), addr(9));
        let list = vec![NameServer::new(None, s1), NameServer::new(None, s2)];
        let static_engine = |without_aa: bool| {
            let mut config = config_with(vec![r1]);
            config.discovery = NsDiscovery::Static(list.clone());
            config.accept_static_without_aa = without_aa;
            engine(config)
        };
        let e = static_engine(false);
        // The first server does not answer for the name; the second names the zone.
        e.transport.reply(
            s1,
            "www.example.org",
            RecordType::SOA,
            Ok(reply(5, false, Vec::new())),
        );
        e.transport.reply(
            s2,
            "www.example.org",
            RecordType::SOA,
            negative("example.org", true, true),
        );
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(found.source(), NsSource::Static);
        assert_eq!(found.servers(), list.as_slice());
        let calls = e.transport.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .all(|(to, ask)| [s1, s2].contains(to) && !ask.recursion),
            "{calls:?}"
        );
        // Nothing of a static list is cached: the next call asks again.
        e.discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(e.transport.total_calls(), 4);

        // Without the AA flag the answer names nothing, unless the option reads it.
        let unflagged = |e: &Engine<Fake>| {
            e.transport.reply(
                s1,
                "www.example.org",
                RecordType::SOA,
                negative("example.org", true, false),
            );
            e.transport.reply(
                s2,
                "www.example.org",
                RecordType::SOA,
                negative("example.org", true, false),
            );
        };
        let e = static_engine(false);
        unflagged(&e);
        let err = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, InspectorError::NoNameServers { detail, .. }
                if detail.contains("static name server") && detail.contains("not_authoritative")),
            "{err:?}"
        );
        let e = static_engine(true);
        unflagged(&e);
        let found = e
            .discovery_of(&name("www.example.org"), None)
            .await
            .unwrap();
        assert_eq!(found.zone(), &zone());
        assert_eq!(e.transport.total_calls(), 1);
    }

    /// A list taken from the cache for a new name keeps its age: a steady flow of new names
    /// in one zone does not keep the list alive past `ns_cache_ttl`, and the zone remembered
    /// for a name does not outlive the list.
    #[tokio::test(start_paused = true)]
    async fn new_names_in_a_cached_zone_do_not_renew_its_list() {
        let r1 = addr(1);
        let e = engine(config_with(vec![r1]));
        delegated(&e, r1);
        let hosts: Vec<String> = (0..8).map(|i| format!("host{i}.example.org")).collect();
        for host in &hosts {
            e.transport.reply(
                r1,
                host,
                RecordType::SOA,
                negative("example.org", true, false),
            );
        }
        // t = 0: the zone is discovered. Then a new name every 60 s, up to t = 240 s: each
        // asks for its zone only and takes the list from the cache.
        e.discovery(&zone(), None).await.unwrap();
        for host in &hosts[..4] {
            tokio::time::advance(Duration::from_secs(60)).await;
            let found = e.discovery_of(&name(host), None).await.unwrap();
            assert_eq!(found.servers()[0].query_addr(), Some(sock("192.0.2.53:53")));
        }
        assert_eq!(e.transport.calls_of(RecordType::NS), 1);

        // The delegation changes. At t = 300 s the list has expired, whatever was looked up
        // meanwhile, and the next new name sees the new servers.
        ns_set(&e.transport, r1, &["ns2.example.net."]);
        a(&e.transport, r1, "ns2.example.net", &["192.0.2.54"]);
        tokio::time::advance(Duration::from_secs(60)).await;
        let found = e.discovery_of(&name(&hosts[4]), None).await.unwrap();
        assert_eq!(found.servers()[0].query_addr(), Some(sock("192.0.2.54:53")));
        assert_eq!(e.transport.calls_of(RecordType::NS), 2);
        // So does the zone itself, and a name that was looked up 60 s ago: its entry was as
        // old as the list it pointed to, and is asked for again.
        let found = e.discovery(&zone(), None).await.unwrap();
        assert_eq!(found.servers()[0].query_addr(), Some(sock("192.0.2.54:53")));
        let soa_calls = e.transport.calls_of(RecordType::SOA);
        let found = e.discovery_of(&name(&hosts[3]), None).await.unwrap();
        assert_eq!(found.servers()[0].query_addr(), Some(sock("192.0.2.54:53")));
        assert_eq!(e.transport.calls_of(RecordType::SOA), soa_calls + 1);
        assert_eq!(e.transport.calls_of(RecordType::NS), 2);
    }
}
