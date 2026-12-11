//! Configuration of the inspector (design section 8.2).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::time::Duration;

use super::InspectorError;
use crate::name::TargetName;

/// Cloudflare (1.1.1.1), Google (8.8.8.8) and Quad9 (9.9.9.9), port 53.
pub const PUBLIC_RESOLVERS: &[SocketAddr] = &[
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53)),
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53)),
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(9, 9, 9, 9), 53)),
];

const fn root_v4(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(a, b, c, d), 53))
}

const fn root_v6(segments: [u16; 8]) -> SocketAddr {
    let [a, b, c, d, e, f, g, h] = segments;
    SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::new(a, b, c, d, e, f, g, h),
        53,
        0,
        0,
    ))
}

/// The root servers, `a.root-servers.net` to `m.root-servers.net`, port 53: the thirteen IPv4
/// addresses, then the thirteen IPv6 addresses in the same order. The root hints of
/// [`NsDiscovery::from_root`].
///
/// From the root hints file IANA publishes, <https://www.internic.net/domain/named.root> (last
/// update 2026-11-12, root zone version 2026111201; read on 2026-12-06). Which of them are
/// asked follows [`InspectorConfig::ip_families`].
pub const ROOT_SERVERS: &[SocketAddr] = &[
    root_v4(198, 41, 0, 4),
    root_v4(170, 247, 170, 2),
    root_v4(192, 33, 4, 12),
    root_v4(199, 7, 91, 13),
    root_v4(192, 203, 230, 10),
    root_v4(192, 5, 5, 241),
    root_v4(192, 112, 36, 4),
    root_v4(198, 97, 190, 53),
    root_v4(192, 36, 148, 17),
    root_v4(192, 58, 128, 30),
    root_v4(193, 0, 14, 129),
    root_v4(199, 7, 83, 42),
    root_v4(202, 12, 27, 33),
    root_v6([0x2001, 0x503, 0xba3e, 0, 0, 0, 0x2, 0x30]),
    root_v6([0x2801, 0x1b8, 0x10, 0, 0, 0, 0, 0xb]),
    root_v6([0x2001, 0x500, 0x2, 0, 0, 0, 0, 0xc]),
    root_v6([0x2001, 0x500, 0x2d, 0, 0, 0, 0, 0xd]),
    root_v6([0x2001, 0x500, 0xa8, 0, 0, 0, 0, 0xe]),
    root_v6([0x2001, 0x500, 0x2f, 0, 0, 0, 0, 0xf]),
    root_v6([0x2001, 0x500, 0x12, 0, 0, 0, 0, 0xd0d]),
    root_v6([0x2001, 0x500, 0x1, 0, 0, 0, 0, 0x53]),
    root_v6([0x2001, 0x7fe, 0, 0, 0, 0, 0, 0x53]),
    root_v6([0x2001, 0x503, 0xc27, 0, 0, 0, 0x2, 0x30]),
    root_v6([0x2001, 0x7fd, 0, 0, 0, 0, 0, 0x1]),
    root_v6([0x2001, 0x500, 0x9f, 0, 0, 0, 0, 0x42]),
    root_v6([0x2001, 0xdc3, 0, 0, 0, 0, 0, 0x35]),
];

/// Upper bound on the root hints of one configuration: the published list has 26 addresses.
pub(crate) const MAX_ROOT_HINTS: usize = 32;

/// Upper bound on the resolvers of one configuration. Every resolver may be asked during one
/// discovery, and every resolver is asked by one CNAME lookup, so the list is kept short.
pub(crate) const MAX_RESOLVERS: usize = 16;

/// How the inspector finds the authoritative name servers of a zone.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum NsDiscovery {
    /// Ask the resolvers for the zone's NS rrset and the servers' addresses
    /// (design section 8.3, `docs/design/08-inspector.md` in the repository).
    Recursive,
    /// Use exactly these servers for every zone. The list is used as given: no address filter
    /// and no cache apply, because the application chose the addresses. Their answers need the
    /// AA flag unless [`InspectorConfig::accept_static_without_aa`] is set.
    ///
    /// Loopback and private addresses are accepted. An address no query can be sent to is
    /// [`InspectorError::Config`] at construction: port 0, the unspecified address (`0.0.0.0`,
    /// `::`) or a multicast address, also as an IPv4-mapped IPv6 address.
    Static(Vec<NameServer>),
    /// Follow the delegations from these root servers down to the zone, asking no resolver
    /// (design section 8.12, `docs/design/08-inspector.md` in the repository). The list is the
    /// root hints; [`NsDiscovery::from_root`] is this variant with [`ROOT_SERVERS`].
    ///
    /// The zone's own NS set is taken from one of its servers, and the address of every name
    /// server is established the same way, from the root. What a referral names is asked on
    /// port 53 and only where the address policy accepts the address;
    /// [`InspectorConfig::ip_families`] decides which root hints, which glue and which
    /// address records are used. The servers found always need the AA flag. One discovery
    /// asks at most 160 questions, one at a time, within
    /// [`InspectorConfig::discovery_timeout`]; the result is cached like that of
    /// [`NsDiscovery::Recursive`].
    ///
    /// [`InspectorConfig::resolvers`] is not used by this discovery, and nothing falls back
    /// to it: when no root server gives a usable answer the discovery fails with
    /// [`DiscoveryFailure::RootUnreachable`](super::DiscoveryFailure::RootUnreachable), and
    /// the application decides what to ask instead. The resolvers still serve
    /// [`Inspector::query_recursive`](super::Inspector::query_recursive) and the CNAME lookup.
    ///
    /// A server asked as a root is held to what a root server answers with authority: the
    /// root zone's own names (the root and the top-level names), the names under
    /// `root-servers.net`, and NXDOMAIN with the root's SOA for a top-level domain that does
    /// not exist. Any other authoritative answer from it, such as records of
    /// `mail.example.org`, is not taken: something else answers DNS at that address, as a
    /// network that redirects port 53 to its own resolver does, and when no root gives a
    /// usable answer the discovery fails with
    /// [`DiscoveryFailure::RootUnreachable`](super::DiscoveryFailure::RootUnreachable).
    ///
    /// The hints are the application's choice, like the resolvers: no address policy applies
    /// to them, so a private root or a stub server of a test can stand in, as long as it
    /// answers as a root server does (a referral for a name below a top-level domain). A stub
    /// that answers every zone with authority itself belongs in [`NsDiscovery::Static`]. At
    /// least one and
    /// at most 32, at least one of them in the configured address families, none with port 0,
    /// the unspecified address or a multicast address:
    /// [`InspectorError::Config`] otherwise.
    Iterative(Vec<SocketAddr>),
}

impl NsDiscovery {
    /// Discovery from the root with the root hints compiled into the crate:
    /// [`NsDiscovery::Iterative`] over [`ROOT_SERVERS`].
    #[must_use]
    pub fn from_root() -> NsDiscovery {
        NsDiscovery::Iterative(ROOT_SERVERS.to_vec())
    }
}

/// Where a list of name servers came from: what an application shows as the source of the
/// answers it read from them.
///
/// The servers of a list are the zone's authoritative name servers in every case; the source
/// says who named them. Answers of [`Inspector::query_recursive`](super::Inspector::query_recursive)
/// have no such value: their source is the resolver each one is paired with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NsSource {
    /// The list the application configured ([`NsDiscovery::Static`]).
    Static,
    /// The configured recursive resolvers named the servers ([`NsDiscovery::Recursive`]).
    Recursive,
    /// The delegations were followed from the root servers, and no resolver was asked
    /// ([`NsDiscovery::Iterative`]).
    Iterative,
}

impl NsSource {
    /// A short stable name: `static`, `recursive` or `iterative`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            NsSource::Static => "static",
            NsSource::Recursive => "recursive",
            NsSource::Iterative => "iterative",
        }
    }
}

impl std::fmt::Display for NsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NsSource::Static => "the configured static list",
            NsSource::Recursive => "the configured recursive resolvers",
            NsSource::Iterative => "the delegations from the root",
        })
    }
}

/// Address families of discovered name servers to query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IpFamilies {
    /// IPv4 only (`A` records of the NS names).
    V4,
    /// IPv6 only (`AAAA` records of the NS names).
    V6,
    /// Both. Every address is a server that has to agree, so a host without working IPv6 egress
    /// should not choose this.
    Both,
}

impl IpFamilies {
    pub(crate) fn wants_v4(self) -> bool {
        matches!(self, IpFamilies::V4 | IpFamilies::Both)
    }

    pub(crate) fn wants_v6(self) -> bool {
        matches!(self, IpFamilies::V6 | IpFamilies::Both)
    }
}

/// One authoritative name server: an address, and the NS name it was found under when known.
///
/// Discovery also returns the servers it cannot ask (design section 8.3,
/// `docs/design/08-inspector.md` in the repository): an NS name for which the resolvers answered
/// that it has no address in the configured families, and every address the address policy refuses.
/// Such an entry has [`not_asked`](NameServer::not_asked) set; it is never queried, and in
/// [`Inspector::observe`](super::Inspector::observe) and
/// [`Inspector::wait`](super::Inspector::wait) it is a row whose answers are
/// [`Answer::NotAsked`](super::Answer::NotAsked) and which never satisfies anything. A wait over a
/// zone with such a server therefore runs to its timeout, and the report says why, unless
/// [`WaitOptions::ignore_unaskable_name_servers`](super::WaitOptions::ignore_unaskable_name_servers)
/// leaves such servers out of the condition.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct NameServer {
    /// The NS name, when known.
    pub name: Option<TargetName>,
    /// The address queries are sent to, on port 53 for discovered servers. For a server that is
    /// not asked: the refused address, or `None` when the NS name has no address in the
    /// configured families.
    pub addr: Option<SocketAddr>,
    /// Why this server is not asked; `None` for a server that is asked.
    pub not_asked: Option<NotAsked>,
}

impl NameServer {
    /// A server at `addr` that is asked, optionally with its NS name.
    #[must_use]
    pub fn new(name: Option<TargetName>, addr: SocketAddr) -> NameServer {
        NameServer {
            name,
            addr: Some(addr),
            not_asked: None,
        }
    }

    /// A server that is not asked, for the given reason.
    pub(crate) fn unasked(
        name: Option<TargetName>,
        addr: Option<SocketAddr>,
        reason: NotAsked,
    ) -> NameServer {
        NameServer {
            name,
            addr,
            not_asked: Some(reason),
        }
    }

    /// The address to query: `addr` when the server is asked, `None` otherwise.
    #[must_use]
    pub fn query_addr(&self) -> Option<SocketAddr> {
        match self.not_asked {
            Some(_) => None,
            None => self.addr,
        }
    }

    /// Why the server is not asked, `None` when it is. An entry without an address counts as
    /// [`NotAsked::NoAddress`] whatever `not_asked` says.
    pub(crate) fn reason(&self) -> Option<NotAsked> {
        match (self.not_asked, self.addr) {
            (Some(reason), _) => Some(reason),
            (None, None) => Some(NotAsked::NoAddress),
            (None, Some(_)) => None,
        }
    }
}

/// Why a name server is not asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NotAsked {
    /// The resolvers answered that the NS name has no address in the configured
    /// [`IpFamilies`] (NODATA or NXDOMAIN for every family asked).
    NoAddress,
    /// The address policy refuses the address, for a reason in [`AddressRefusal`]
    /// (design section 8.3, `docs/design/08-inspector.md` in the repository).
    AddressRefused(AddressRefusal),
    /// The question could not be sent to the address at all: the host has no route to the
    /// network or the host of the address, its network is down, or the host does not support
    /// the address family (as an IPv6 address on a host without working IPv6). Nothing left
    /// the host, so the server was not asked; a server that is asked and stays silent is
    /// [`Answer::Timeout`](super::Answer::Timeout) instead.
    ///
    /// Only an answer, and only with [`InspectorConfig::report_no_route`] on: then a question
    /// in a round ([`Inspector::observe`](super::Inspector::observe),
    /// [`Inspector::wait`](super::Inspector::wait), the links of
    /// [`Inspector::resolve`](super::Inspector::resolve)) that cannot be sent is
    /// [`Answer::NotAsked`](super::Answer::NotAsked) with this reason instead of
    /// [`Answer::Failed`](super::Answer::Failed). Discovery never sets it in
    /// [`NameServer::not_asked`]: whether a question can be sent is known only when one is
    /// (design section 8.4).
    NoRoute,
}

impl NotAsked {
    /// A short stable description.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            NotAsked::NoAddress => "no address in the configured address families",
            NotAsked::AddressRefused(reason) => reason.as_str(),
            NotAsked::NoRoute => "no route to the address from this host",
        }
    }
}

impl std::fmt::Display for NotAsked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotAsked::NoAddress | NotAsked::NoRoute => f.write_str(self.as_str()),
            NotAsked::AddressRefused(reason) => write!(f, "address refused: {}", reason.as_str()),
        }
    }
}

/// Why the address policy refuses a discovered name-server address. The reasons marked "private"
/// are lifted by `allow_private_addresses`; the others apply regardless
/// (design section 8.3, `docs/design/08-inspector.md` in the repository).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AddressRefusal {
    /// `0.0.0.0/8`, `::`.
    Unspecified,
    /// `127.0.0.0/8`, `::1`.
    Loopback,
    /// `169.254.0.0/16`, `fe80::/10`.
    LinkLocal,
    /// `224.0.0.0/4`, `ff00::/8`.
    Multicast,
    /// `240.0.0.0/4` with the limited broadcast address.
    Reserved,
    /// The parts of `192.0.0.0/24` and `2001::/23` (IETF protocol assignments) the registries do
    /// not mark globally reachable.
    ProtocolAssignment,
    /// `192.88.99.0/24`, the deprecated 6to4 relay anycast block (RFC 7526).
    Relay6to4,
    /// `198.18.0.0/15`, `2001:2::/48`.
    Benchmarking,
    /// An IPv6 address outside the global unicast space `2000::/3`, not covered by another
    /// reason.
    NotGlobalUnicast,
    /// `::ffff:0:0/96`: an IPv4 address written as IPv6, which the registry marks as neither a
    /// destination nor globally reachable.
    Ipv4Mapped,
    /// `::/96`: the IPv4-compatible form, deprecated by RFC 4291 section 2.5.5.1.
    Ipv4Compatible,
    /// Private: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` (RFC 1918).
    Private,
    /// Private: `100.64.0.0/10` (RFC 6598).
    SharedAddressSpace,
    /// Private: `fc00::/7` (RFC 4193).
    UniqueLocal,
    /// Private: the deprecated site-local `fec0::/10` (RFC 3879).
    SiteLocal,
    /// Private: `64:ff9b:1::/48`, the local-use IPv4/IPv6 translation prefix (RFC 8215).
    LocalTranslation,
}

impl AddressRefusal {
    /// A short stable description.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            AddressRefusal::Unspecified => "unspecified",
            AddressRefusal::Loopback => "loopback",
            AddressRefusal::LinkLocal => "link-local",
            AddressRefusal::Multicast => "multicast",
            AddressRefusal::Reserved => "broadcast or reserved",
            AddressRefusal::ProtocolAssignment => "IETF protocol assignment",
            AddressRefusal::Relay6to4 => "deprecated 6to4 relay anycast",
            AddressRefusal::Benchmarking => "benchmarking",
            AddressRefusal::NotGlobalUnicast => "not global unicast",
            AddressRefusal::Ipv4Mapped => "IPv4-mapped",
            AddressRefusal::Ipv4Compatible => "IPv4-compatible",
            AddressRefusal::Private => "private",
            AddressRefusal::SharedAddressSpace => "shared address space",
            AddressRefusal::UniqueLocal => "unique-local",
            AddressRefusal::SiteLocal => "site-local",
            AddressRefusal::LocalTranslation => "local-use translation",
        }
    }
}

impl std::fmt::Display for AddressRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Configuration of an [`Inspector`](super::Inspector).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct InspectorConfig {
    /// Recursive resolvers. Default: [`PUBLIC_RESOLVERS`]. They serve discovery through
    /// resolvers ([`NsDiscovery::Recursive`]),
    /// [`Inspector::query_recursive`](super::Inspector::query_recursive) and the CNAME lookup;
    /// the list may be empty when none of these is used. At most 16, each server once: a
    /// second entry for an address already listed is
    /// [`InspectorError::Config`](super::InspectorError::Config), so that one resolver cannot
    /// give both answers of the CNAME quorum. An IPv4-mapped IPv6 address is compared as its
    /// IPv4 address: `192.0.2.1:53` and `[::ffff:192.0.2.1]:53` are one server listed twice.
    ///
    /// The order matters. Discovery tries them one after another and takes the first usable
    /// answer. The CNAME lookup ([`CnameLookup`](crate::dns01::CnameLookup)) asks all of them
    /// at once and counts their answers in this order, whatever order they arrive in: a resolver
    /// is counted only once every resolver before it has answered, failed or timed out, and the
    /// first two votes so counted decide (design section 8.7).
    /// [`Inspector::wait_ready`](super::Inspector::wait_ready) checks the first endpoints
    /// required by its policy, in this order, without substituting other resolvers.
    ///
    /// The addresses are the application's choice and no address policy applies to them:
    /// loopback and private addresses are accepted. An address no query can be sent to is
    /// [`InspectorError::Config`](super::InspectorError::Config) at construction: port 0, the
    /// unspecified address (`0.0.0.0`, `::`) or a multicast address, also as an IPv4-mapped
    /// IPv6 address. A resolver on this host is `127.0.0.1` or `::1`, not `0.0.0.0`.
    pub resolvers: Vec<SocketAddr>,
    /// How name servers are found. Default: [`NsDiscovery::Recursive`]. The other ways are a
    /// list of the application's ([`NsDiscovery::Static`]) and the delegations from the root
    /// ([`NsDiscovery::from_root`]).
    pub discovery: NsDiscovery,
    /// Address families of discovered name servers to query. Default: [`IpFamilies::V4`]. For
    /// discovery from the root also the families of the root servers and of the servers on the
    /// way down that are asked.
    pub ip_families: IpFamilies,
    /// Limit for one question to one server, including a TCP retry. Default 3 s.
    ///
    /// A question that has no answer when half of this time has passed is sent once more,
    /// without EDNS, and an answer to either datagram is taken: a lost datagram, or a server
    /// that drops queries with EDNS without answering, costs half of the timeout and not a
    /// question without an answer. A server that takes longer than half of the timeout to
    /// answer is therefore sent the question twice.
    pub query_timeout: Duration,
    /// How long a discovered server list is reused. Default 300 s. Zero disables the cache.
    ///
    /// The list is reused as a whole, the servers that are not asked
    /// ([`NameServer::not_asked`](super::NameServer::not_asked)) included. A failed discovery
    /// is not cached; the one failure the inspector can remember, when the application asks for
    /// it, is an unreachable root ([`InspectorConfig::root_unreachable_ttl`], zero by default).
    /// [`Inspector::wait`](super::Inspector::wait) discovers the servers once,
    /// when it starts, and keeps that list until it returns. A change of the zone's delegation
    /// is therefore not seen by a wait that is running, nor by a call that starts while the
    /// cached list is younger than this value. With zero every call discovers the servers anew;
    /// a wait still keeps its list for its whole duration.
    ///
    /// Discovery from the root ([`NsDiscovery::Iterative`]) also remembers the delegations it
    /// followed below the top-level domains, for later discoveries. A delegation is used for at
    /// most 30 s, and no longer than the smallest TTL of its referral and this value, all
    /// counted from its arrival, nor longer than 30 s or this value, whichever is shorter,
    /// counted from the oldest delegation the discovery that learned it relied on. A list found
    /// through it lives in the list cache as any other, no longer than this value from when the
    /// oldest delegation behind it was learned. So what a server answering at the addresses of
    /// top-level or zone servers said is bounded by this value after it said it, as without the
    /// memory; once this value has passed since a delegation changed, no list that rests on
    /// the old one is used, and once 30 s have passed (or this value, when shorter), no
    /// remembered delegation. Within that time a discovery can follow a remembered delegation
    /// that has changed since while its old servers still answer for the zone, where without
    /// the memory it would have followed the new one; when they do not answer usefully
    /// (silent, lame, refusing, or whose names no longer have an address), it asks the parent
    /// again. Every discovery still asks a root server first. While the delegations do not
    /// change, a discovery returns what it returns without the memory, unless without it the
    /// discovery would run out of its 160 questions or of
    /// [`InspectorConfig::discovery_timeout`]; only the questions it sends differ. With zero
    /// nothing is remembered either.
    pub ns_cache_ttl: Duration,
    /// Upper bound on the name servers (addresses) of one zone. Default 32.
    pub max_servers: usize,
    /// Limit for the whole discovery of one zone's servers. Default 10 s.
    pub discovery_timeout: Duration,
    /// Accept discovered name-server addresses in private ranges (RFC 1918, RFC 6598, RFC 4193, the
    /// deprecated site-local `fec0::/10` and the local-use translation prefix `64:ff9b:1::/48`),
    /// also when embedded in a 6to4, Teredo, NAT64 or ISATAP address. Default false. The other
    /// reasons of [`AddressRefusal`] apply regardless (design section 8.3,
    /// `docs/design/08-inspector.md` in the repository). A refused address is not left out: it is
    /// reported as a server that is not asked.
    pub allow_private_addresses: bool,
    /// Read an answer without the AA flag from a server of a static list
    /// ([`NsDiscovery::Static`]) by its content, as if the flag were set. Default false.
    ///
    /// Off, an answer without AA is [`Answer::NotAuthoritative`](super::Answer::NotAuthoritative)
    /// and satisfies nothing, from every server. On, an answer without AA from a server of the
    /// static list is classified like an authoritative one: records of the asked type are
    /// [`Answer::Records`](super::Answer::Records), an empty NOERROR answer is
    /// [`Answer::NoData`](super::Answer::NoData), NXDOMAIN is
    /// [`Answer::NxDomain`](super::Answer::NxDomain), a CNAME is
    /// [`Answer::Cname`](super::Answer::Cname). This serves a static list that points at a test
    /// DNS server which answers correctly but never sets AA.
    ///
    /// **Risk.** With the option on, whatever a server of the static list answers is believed.
    /// A recursive resolver, a forwarder or a caching server in the list counts as the zone's
    /// authority: its cached or stale answer can satisfy a wait. Put only servers in the list
    /// that answer from the zone's own data.
    ///
    /// What stays as it is: the ID and question checks, the response-code handling (REFUSED,
    /// SERVFAIL, other codes), the truncation and `FORMERR` retries, the CNAME rules and the
    /// size limits. A referral stays [`Answer::NotAuthoritative`](super::Answer::NotAuthoritative):
    /// an answer without AA whose answer section is empty and whose authority section holds NS
    /// records and no SOA is never read as NODATA or NXDOMAIN, whatever its response code
    /// (RFC 2308 sections 2.1 and 2.2.1: without AA, such a negative answer cannot be told from
    /// a referral). An answer with the AA flag is read exactly as with the option off.
    ///
    /// The option never applies to discovered servers ([`NsDiscovery::Recursive`],
    /// [`NsDiscovery::Iterative`]): for them
    /// the AA flag is always required, because a recursive or lame server must never count as
    /// the zone's authority. With recursive discovery the option has no effect. It does not
    /// apply to [`Inspector::query_server`](super::Inspector::query_server) either, which takes
    /// an address of the caller's choice, not a member of the static list: that call always
    /// requires AA.
    pub accept_static_without_aa: bool,
    /// Most questions (for [`Inspector::observe`](super::Inspector::observe)) or expectations
    /// (for [`Inspector::wait`](super::Inspector::wait)) in one call. Default 32; at least 1 and
    /// at most [`InspectorConfig::QUESTIONS_CEILING`] (256), and not more than
    /// `max_questions_per_round`. A call with more is
    /// [`InspectorError::InvalidInput`](super::InspectorError::InvalidInput) before anything is
    /// sent. A readiness wait counts one name-server question and, when its policy requires
    /// resolvers, one recursive question.
    pub max_questions: usize,
    /// Most questions in one round: the servers that are asked times the distinct questions of
    /// the call. Default 1024; at least `max_questions` and at most
    /// [`InspectorConfig::QUESTIONS_PER_ROUND_CEILING`] (8192). A call whose round would hold
    /// more is [`InspectorError::InvalidInput`](super::InspectorError::InvalidInput) after
    /// discovery and before any question is sent to a name server. A readiness wait also counts
    /// one question per required resolver against this limit, and asks them in a separate stage
    /// that can take up to one more `query_timeout`.
    ///
    /// This is the load one round puts on name servers the application usually does not run,
    /// and it bounds the duration of a round. A round sends at most `max_questions_per_round`
    /// questions, and with [`InspectorConfig::servfail_retries`] above zero their repeats after
    /// a SERVFAIL. Each of them is at most 3 network exchanges (UDP, UDP without EDNS, TCP).
    /// At most [`InspectorConfig::QUESTIONS_IN_FLIGHT`] (128) questions are under way at a
    /// time, each bounded, with its repeats, by `query_timeout`. One round therefore takes at most
    /// `ceil(max_questions_per_round / 128) × query_timeout`, and more precisely
    /// `ceil(asked servers × distinct questions / 128) × query_timeout`. With the defaults:
    /// 1024 questions, 8 × 3 s = 24 s. At the ceiling: 8192 questions, 64 × `query_timeout`.
    pub max_questions_per_round: usize,
    /// Most CNAME links [`Inspector::resolve`](super::Inspector::resolve) follows. Default 8,
    /// the value of [`CNAME_CHAIN_MAX`](crate::dns01::CNAME_CHAIN_MAX); at most
    /// [`InspectorConfig::CNAME_LINKS_CEILING`] (16). A chain of exactly this many links is
    /// followed to its end; one more ends the call with
    /// [`ChainEnd::TooLong`](super::ChainEnd::TooLong). Zero follows none: a name that is a
    /// CNAME then ends the call that way at once.
    ///
    /// Every link costs the discovery of the zone of its name and one question to every
    /// server of that zone, so the limit also bounds what one call asks of servers the
    /// application does not run.
    pub max_cname_links: usize,
    /// How long a discovery from the root ([`NsDiscovery::Iterative`]) that found the root
    /// unreachable is remembered. Default zero: nothing is remembered, and every discovery
    /// asks the root servers again.
    ///
    /// With a value above zero, a discovery that ends with
    /// [`DiscoveryFailure::RootUnreachable`](super::DiscoveryFailure::RootUnreachable) is
    /// remembered by the inspector for this long. Until then every discovery from the root,
    /// of any zone, fails at once with the same cause and sends nothing; the error says that
    /// it was remembered and how long ago the root was found unreachable (the field
    /// `remembered` of [`InspectorError::NoNameServers`](super::InspectorError::NoNameServers)).
    /// A list of name servers that is still in the cache is returned as before. An application
    /// that falls back to resolvers when the root cannot be reached then pays the timeouts of
    /// the root servers once per this period instead of once per check; 60 s is a reasonable
    /// value.
    ///
    /// Only that one failure is remembered: not a discovery that timed out or that the
    /// deadline of a call ended, and nothing about a single zone. A root server that gives a
    /// usable answer to a discovery that was already under way ends it early.
    /// [`Inspector::root_unreachable`](super::Inspector::root_unreachable) says whether it is in
    /// force. Without effect on the other kinds of discovery.
    pub root_unreachable_ttl: Duration,
    /// How many times a question of a round that a name server answered with SERVFAIL is asked
    /// again at that same server, within the same round. Default 0: never, and the inspector
    /// behaves as without the setting. At most [`InspectorConfig::SERVFAIL_RETRIES_CEILING`]
    /// (3).
    ///
    /// For name servers that answer SERVFAIL to a share of the questions while answering the
    /// rest correctly. [`Inspector::wait`](super::Inspector::wait) needs every server to
    /// satisfy every expectation in the same round, so one SERVFAIL anywhere costs a whole
    /// round; with servers that each fail one question in five, a round with many servers and
    /// questions seldom has none. A repeat inside the round turns most of those SERVFAILs into
    /// the answer the server gives the next time.
    ///
    /// It applies to the rounds of [`Inspector::observe`](super::Inspector::observe),
    /// [`Inspector::observe_at`](super::Inspector::observe_at),
    /// [`Inspector::wait`](super::Inspector::wait),
    /// [`Inspector::wait_at`](super::Inspector::wait_at) and the links of
    /// [`Inspector::resolve`](super::Inspector::resolve), the same calls made through
    /// [`Inspector::within`](super::Inspector::within) included. Not to discovery, not to
    /// [`Inspector::query_server`](super::Inspector::query_server), not to the resolvers
    /// ([`Inspector::query_recursive`](super::Inspector::query_recursive), the CNAME lookup).
    ///
    /// A repeat is sent at once, to the address that answered SERVFAIL and to no other, as a
    /// question of its own (a new socket, a new ID, its own event). Only SERVFAIL is repeated.
    /// The first question and its repeats share one
    /// [`query_timeout`](InspectorConfig::query_timeout), counted from the first question, and
    /// the deadline of a call made through [`Inspector::within`](super::Inspector::within): no
    /// repeat is sent once either has passed, and a repeat is cut when either passes. The time
    /// bounds of a round and of a wait therefore stay as they are. The answer of a server is
    /// that of its last repeat; a repeat that gets no answer in the time left leaves the
    /// SERVFAIL in the row. [`ServerReport::servfail_retries`](super::ServerReport::servfail_retries)
    /// counts the repeats sent to a server in the last round of a wait.
    ///
    /// The cost: a server that keeps answering SERVFAIL is asked each such question up to
    /// `1 + servfail_retries` times per round, so a round can send up to that many times
    /// [`max_questions_per_round`](InspectorConfig::max_questions_per_round) questions, the
    /// repeats all to servers that answered SERVFAIL.
    pub servfail_retries: u8,
    /// Report a question to a name server that cannot be sent at all as
    /// [`Answer::NotAsked`](super::Answer::NotAsked) with [`NotAsked::NoRoute`] instead of
    /// [`Answer::Failed`](super::Answer::Failed). Default false: such a question is
    /// `Failed` with the text of the network error, as before the setting existed.
    ///
    /// A question cannot be sent when opening the UDP socket for the address family fails
    /// because the host does not support the family, or when connecting that socket or sending
    /// the first datagram fails because the host has no route to the network or the host of
    /// the address, or its network is down. These are errors of the host, before anything
    /// leaves it, not of the server: an IPv6 address on a host without working IPv6 is the
    /// usual case. An error after the first datagram left (on its repeat, on a receive, over
    /// TCP) can follow a question the server received, and stays `Failed`. A host with a route
    /// whose packets are lost further on cannot be told from a silent server: its questions
    /// are [`Answer::Timeout`](super::Answer::Timeout) (design section 8.4).
    ///
    /// It applies to the rounds of [`Inspector::observe`](super::Inspector::observe),
    /// [`Inspector::observe_at`](super::Inspector::observe_at),
    /// [`Inspector::wait`](super::Inspector::wait),
    /// [`Inspector::wait_at`](super::Inspector::wait_at) and the links of
    /// [`Inspector::resolve`](super::Inspector::resolve), through
    /// [`Inspector::within`](super::Inspector::within) too. Not to discovery, not to
    /// [`Inspector::query_server`](super::Inspector::query_server), not to the resolvers.
    ///
    /// With it on, [`WaitOptions::ignore_unaskable_name_servers`](super::WaitOptions::ignore_unaskable_name_servers)
    /// also leaves out of the condition of a round every server none of whose questions in
    /// that round could be sent, and [`Report::no_route_ignored`](super::Report::no_route_ignored)
    /// counts them. A server whose NS name has addresses in two families and can be asked over
    /// one of them is still waited for at that address: a wait over
    /// [`IpFamilies::Both`] on a host without IPv6 is then satisfied by the IPv4 addresses.
    pub report_no_route: bool,
}

impl Default for InspectorConfig {
    fn default() -> InspectorConfig {
        InspectorConfig {
            resolvers: PUBLIC_RESOLVERS.to_vec(),
            discovery: NsDiscovery::Recursive,
            ip_families: IpFamilies::V4,
            query_timeout: Duration::from_secs(3),
            ns_cache_ttl: Duration::from_secs(300),
            max_servers: 32,
            discovery_timeout: Duration::from_secs(10),
            allow_private_addresses: false,
            accept_static_without_aa: false,
            max_questions: 32,
            max_questions_per_round: 1024,
            max_cname_links: crate::dns01::CNAME_CHAIN_MAX,
            root_unreachable_ttl: Duration::ZERO,
            servfail_retries: 0,
            report_no_route: false,
        }
    }
}

impl InspectorConfig {
    /// The largest accepted `max_questions`: 256. It is several times what one zone's
    /// propagation check needs, and at the default `max_servers` (32) it fills the largest
    /// round, [`InspectorConfig::QUESTIONS_PER_ROUND_CEILING`].
    pub const QUESTIONS_CEILING: usize = 256;

    /// The largest accepted `max_questions_per_round`: 8192, that is
    /// [`InspectorConfig::QUESTIONS_CEILING`] questions at 32 servers. A round of that size
    /// takes at most 64 × `query_timeout` and is load on name servers the application does not
    /// run, which is why there is a ceiling at all.
    pub const QUESTIONS_PER_ROUND_CEILING: usize = 8192;

    /// The largest accepted `max_cname_links`: 16. A chain that long is already a
    /// misconfiguration; resolvers give up at about that length.
    pub const CNAME_LINKS_CEILING: usize = 16;

    /// Questions of one round in flight at the same time: 128, fixed. Each holds one socket.
    pub const QUESTIONS_IN_FLIGHT: usize = 128;

    /// The largest accepted `servfail_retries`: 3. With it, a server that answers SERVFAIL to
    /// every question is asked each question four times per round; a server that fails more
    /// often than that is not helped by more repeats in the same moment.
    pub const SERVFAIL_RETRIES_CEILING: u8 = 3;

    /// True when answers from the servers of a list from `source` are read without requiring
    /// the AA flag: only for a static list with [`InspectorConfig::accept_static_without_aa`]
    /// set.
    pub(crate) fn reads_without_aa(&self, source: NsSource) -> bool {
        self.accept_static_without_aa && source == NsSource::Static
    }

    /// The source of the lists the configured discovery returns.
    pub(crate) fn source(&self) -> NsSource {
        match &self.discovery {
            NsDiscovery::Recursive => NsSource::Recursive,
            NsDiscovery::Static(_) => NsSource::Static,
            NsDiscovery::Iterative(_) => NsSource::Iterative,
        }
    }

    /// Checks the configuration; the reasons are the `Config` errors of [`Inspector::new`].
    ///
    /// [`Inspector::new`]: super::Inspector::new
    pub(crate) fn validate(&self) -> Result<(), InspectorError> {
        let fail = |detail: &str| Err(InspectorError::config(detail));
        if self.query_timeout.is_zero() {
            return fail("query_timeout must be greater than zero");
        }
        if self.discovery_timeout.is_zero() {
            return fail("discovery_timeout must be greater than zero");
        }
        if self.max_servers == 0 {
            return fail("max_servers must be at least 1");
        }
        if self.max_questions == 0 {
            return fail("max_questions must be at least 1");
        }
        if self.max_questions > Self::QUESTIONS_CEILING {
            return Err(InspectorError::config(&format!(
                "max_questions is {}, more than the ceiling of {}",
                self.max_questions,
                Self::QUESTIONS_CEILING
            )));
        }
        if self.max_questions_per_round > Self::QUESTIONS_PER_ROUND_CEILING {
            return Err(InspectorError::config(&format!(
                "max_questions_per_round is {}, more than the ceiling of {}",
                self.max_questions_per_round,
                Self::QUESTIONS_PER_ROUND_CEILING
            )));
        }
        // Otherwise a call with max_questions questions could not run even at one server.
        if self.max_questions_per_round < self.max_questions {
            return Err(InspectorError::config(&format!(
                "max_questions_per_round ({}) is less than max_questions ({})",
                self.max_questions_per_round, self.max_questions
            )));
        }
        if self.max_cname_links > Self::CNAME_LINKS_CEILING {
            return Err(InspectorError::config(&format!(
                "max_cname_links is {}, more than the ceiling of {}",
                self.max_cname_links,
                Self::CNAME_LINKS_CEILING
            )));
        }
        if self.servfail_retries > Self::SERVFAIL_RETRIES_CEILING {
            return Err(InspectorError::config(&format!(
                "servfail_retries is {}, more than the ceiling of {}",
                self.servfail_retries,
                Self::SERVFAIL_RETRIES_CEILING
            )));
        }
        if self.resolvers.len() > MAX_RESOLVERS {
            return fail("more than 16 resolvers");
        }
        for resolver in &self.resolvers {
            if let Some(why) = unusable(*resolver) {
                return Err(InspectorError::config(&format!(
                    "resolver {resolver} {why}"
                )));
            }
        }
        // A resolver listed twice would count twice toward the CNAME quorum (design 8.7).
        for (at, resolver) in self.resolvers.iter().enumerate() {
            if self
                .resolvers
                .iter()
                .skip(at + 1)
                .any(|other| server_of(*other) == server_of(*resolver))
            {
                return fail("a resolver is listed more than once");
            }
        }
        match &self.discovery {
            NsDiscovery::Recursive => {
                if self.resolvers.is_empty() {
                    return fail("recursive discovery needs at least one resolver");
                }
            }
            NsDiscovery::Static(servers) => {
                if servers.is_empty() {
                    return fail("the static name-server list is empty");
                }
                if servers.len() > self.max_servers {
                    return fail("the static name-server list is longer than max_servers");
                }
                // The application chose these servers to be asked.
                for server in servers {
                    let Some(addr) = server.query_addr() else {
                        return fail("a static name server has no address or is marked not asked");
                    };
                    if let Some(why) = unusable(addr) {
                        return Err(InspectorError::config(&format!(
                            "static name server {addr} {why}"
                        )));
                    }
                }
            }
            NsDiscovery::Iterative(roots) => {
                if roots.is_empty() {
                    return fail("discovery from the root needs at least one root hint");
                }
                if roots.len() > MAX_ROOT_HINTS {
                    return fail("more than 32 root hints");
                }
                for root in roots {
                    if let Some(why) = unusable(*root) {
                        return Err(InspectorError::config(&format!("root hint {root} {why}")));
                    }
                }
                let families = self.ip_families;
                let asked = roots.iter().any(|root| match root.ip().to_canonical() {
                    IpAddr::V4(_) => families.wants_v4(),
                    IpAddr::V6(_) => families.wants_v6(),
                });
                if !asked {
                    return fail("no root hint is in the configured address families");
                }
            }
        }
        Ok(())
    }
}

/// What tells one configured server from another: the address in canonical form, so that an
/// IPv4-mapped IPv6 address is its IPv4 address as in [`unusable`], the port, and the scope of
/// an IPv6 address. Two spellings of one socket address give the same value; the flow label of
/// an IPv6 address is not part of it.
fn server_of(addr: SocketAddr) -> (IpAddr, u16, u32) {
    let scope = match addr {
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_none() => v6.scope_id(),
        _ => 0,
    };
    (addr.ip().to_canonical(), addr.port(), scope)
}

/// Why no query can be sent to `addr`, an address the application configured; `None` for an
/// address that can be asked. This is not the address policy of discovery (design section 8.3,
/// step 4): loopback, link-local and private addresses are the application's to choose. Only
/// what cannot be the address of one server is refused: no port, the unspecified address, and
/// a multicast group. An IPv4-mapped IPv6 address is judged as its IPv4 address.
fn unusable(addr: SocketAddr) -> Option<&'static str> {
    let ip = addr.ip().to_canonical();
    if addr.port() == 0 {
        Some("has port 0")
    } else if ip.is_unspecified() {
        Some("is the unspecified address")
    } else if ip.is_multicast() {
        Some("is a multicast address")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_resolver(addr: &str) -> InspectorConfig {
        InspectorConfig {
            resolvers: vec![addr.parse().unwrap()],
            ..InspectorConfig::default()
        }
    }

    fn with_static(addr: &str) -> InspectorConfig {
        InspectorConfig {
            resolvers: Vec::new(),
            discovery: NsDiscovery::Static(vec![NameServer::new(None, addr.parse().unwrap())]),
            ..InspectorConfig::default()
        }
    }

    fn refusal(config: &InspectorConfig) -> Option<String> {
        match config.validate() {
            Ok(()) => None,
            Err(InspectorError::Config { detail }) => Some(detail),
            Err(other) => panic!("expected a configuration error, got {other:?}"),
        }
    }

    #[test]
    fn an_address_no_query_can_be_sent_to_is_a_configuration_error() {
        let cases = [
            ("192.0.2.1:0", "has port 0"),
            ("[2001:db8::1]:0", "has port 0"),
            ("127.0.0.1:0", "has port 0"),
            ("0.0.0.0:53", "is the unspecified address"),
            ("[::]:53", "is the unspecified address"),
            ("[::ffff:0.0.0.0]:53", "is the unspecified address"),
            ("224.0.0.251:5353", "is a multicast address"),
            ("239.255.255.250:53", "is a multicast address"),
            ("[ff02::fb]:5353", "is a multicast address"),
            ("[::ffff:224.0.0.1]:53", "is a multicast address"),
        ];
        for (addr, why) in cases {
            let shown: SocketAddr = addr.parse().unwrap();
            assert_eq!(
                refusal(&with_resolver(addr)),
                Some(format!("resolver {shown} {why}")),
                "{addr}"
            );
            assert_eq!(
                refusal(&with_static(addr)),
                Some(format!("static name server {shown} {why}")),
                "{addr}"
            );
        }
    }

    /// One server under two spellings is one resolver: the duplicate check reads an
    /// IPv4-mapped IPv6 address as its IPv4 address, as the address check does.
    #[test]
    fn a_resolver_under_two_spellings_is_listed_twice() {
        let config = |resolvers: &[&str]| InspectorConfig {
            resolvers: resolvers.iter().map(|addr| addr.parse().unwrap()).collect(),
            ..InspectorConfig::default()
        };
        let twice = Some("a resolver is listed more than once".to_owned());
        for resolvers in [
            ["192.0.2.1:53", "[::ffff:192.0.2.1]:53"],
            ["[::ffff:192.0.2.1]:53", "192.0.2.1:53"],
            ["[::ffff:192.0.2.1]:53", "[::ffff:c000:201]:53"],
            ["[2001:db8::1]:53", "[2001:db8:0:0::1]:53"],
        ] {
            assert_eq!(refusal(&config(&resolvers)), twice, "{resolvers:?}");
            // Also with another resolver between the two.
            let apart = [resolvers[0], "198.51.100.7:53", resolvers[1]];
            assert_eq!(refusal(&config(&apart)), twice, "{apart:?}");
        }
        // The flow label is not part of an address.
        let labeled = std::net::SocketAddrV6::new("2001:db8::1".parse().unwrap(), 53, 7, 0);
        let mut flow = config(&["[2001:db8::1]:53"]);
        flow.resolvers.push(labeled.into());
        assert_eq!(refusal(&flow), twice);

        // Different servers: another port, another address, the IPv4-compatible form (which is
        // not the IPv4 address), and one link-local address on two links.
        for resolvers in [
            ["192.0.2.1:53", "192.0.2.1:5353"],
            ["192.0.2.1:53", "[::ffff:192.0.2.2]:53"],
            ["192.0.2.1:53", "[::192.0.2.1]:53"],
            ["[fe80::1%1]:53", "[fe80::1%2]:53"],
        ] {
            assert_eq!(refusal(&config(&resolvers)), None, "{resolvers:?}");
        }
    }

    #[test]
    fn a_bad_address_anywhere_in_a_list_is_found() {
        let mut config = InspectorConfig::default();
        config.resolvers.push("0.0.0.0:53".parse().unwrap());
        assert_eq!(
            refusal(&config).as_deref(),
            Some("resolver 0.0.0.0:53 is the unspecified address")
        );
        let good = NameServer::new(None, "192.0.2.1:53".parse().unwrap());
        let bad = NameServer::new(None, "192.0.2.2:0".parse().unwrap());
        let config = InspectorConfig {
            discovery: NsDiscovery::Static(vec![good, bad]),
            ..InspectorConfig::default()
        };
        assert_eq!(
            refusal(&config).as_deref(),
            Some("static name server 192.0.2.2:0 has port 0")
        );
    }

    #[test]
    fn loopback_private_and_link_local_addresses_stay_the_applications_choice() {
        for addr in [
            "127.0.0.1:53",
            "127.0.0.1:5353",
            "[::1]:53",
            "10.0.0.53:53",
            "192.168.1.1:53",
            "100.64.0.1:53",
            "169.254.1.1:53",
            "[fd00::53]:53",
            "[fe80::1]:53",
            "255.255.255.255:53",
            "[::ffff:127.0.0.1]:53",
            "192.0.2.1:1",
            "192.0.2.1:65535",
        ] {
            assert_eq!(refusal(&with_resolver(addr)), None, "{addr}");
            assert_eq!(refusal(&with_static(addr)), None, "{addr}");
        }
        assert_eq!(refusal(&InspectorConfig::default()), None);
    }

    /// The compiled-in root hints are the addresses of the root hints file IANA publishes
    /// (<https://www.internic.net/domain/named.root>, last update 2026-11-12, root zone
    /// version 2026111201), copied here as text on 2026-12-06.
    #[test]
    fn the_root_hints_are_the_published_ones() {
        let published = [
            ("a", "198.41.0.4", "2001:503:ba3e::2:30"),
            ("b", "170.247.170.2", "2801:1b8:10::b"),
            ("c", "192.33.4.12", "2001:500:2::c"),
            ("d", "199.7.91.13", "2001:500:2d::d"),
            ("e", "192.203.230.10", "2001:500:a8::e"),
            ("f", "192.5.5.241", "2001:500:2f::f"),
            ("g", "192.112.36.4", "2001:500:12::d0d"),
            ("h", "198.97.190.53", "2001:500:1::53"),
            ("i", "192.36.148.17", "2001:7fe::53"),
            ("j", "192.58.128.30", "2001:503:c27::2:30"),
            ("k", "193.0.14.129", "2001:7fd::1"),
            ("l", "199.7.83.42", "2001:500:9f::42"),
            ("m", "202.12.27.33", "2001:dc3::35"),
        ];
        let expected: Vec<SocketAddr> = published
            .iter()
            .map(|(_, v4, _)| *v4)
            .chain(published.iter().map(|(_, _, v6)| *v6))
            .map(|ip| SocketAddr::new(ip.parse().unwrap(), 53))
            .collect();
        assert_eq!(ROOT_SERVERS, expected);
        // Every one of them is an address a query can be sent to, and the list fits the limit.
        assert!(ROOT_SERVERS.iter().all(|root| unusable(*root).is_none()));
        assert!(ROOT_SERVERS.len() <= MAX_ROOT_HINTS);
        let NsDiscovery::Iterative(roots) = NsDiscovery::from_root() else {
            panic!("from_root is discovery from the root");
        };
        assert_eq!(roots, ROOT_SERVERS);
    }

    #[test]
    fn root_hints_are_checked_like_the_other_configured_addresses() {
        let with_roots = |roots: &[&str]| InspectorConfig {
            resolvers: Vec::new(),
            discovery: NsDiscovery::Iterative(roots.iter().map(|a| a.parse().unwrap()).collect()),
            ..InspectorConfig::default()
        };
        assert_eq!(
            refusal(&with_roots(&[])).as_deref(),
            Some("discovery from the root needs at least one root hint")
        );
        assert_eq!(
            refusal(&with_roots(&["192.0.2.1:53", "224.0.0.251:53"])).as_deref(),
            Some("root hint 224.0.0.251:53 is a multicast address")
        );
        assert_eq!(
            refusal(&with_roots(&["[2001:db8::1]:53"])).as_deref(),
            Some("no root hint is in the configured address families")
        );
        // An IPv4-mapped address is an IPv4 hint.
        assert_eq!(refusal(&with_roots(&["[::ffff:192.0.2.1]:53"])), None);
        assert_eq!(refusal(&with_roots(&["127.0.0.1:5353"])), None);
        let many: Vec<String> = (0..33).map(|i| format!("192.0.2.{i}:53")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert_eq!(
            refusal(&with_roots(&many)).as_deref(),
            Some("more than 32 root hints")
        );
        assert_eq!(refusal(&with_roots(&many[1..33])), None);
        let mut from_root = InspectorConfig {
            discovery: NsDiscovery::from_root(),
            ..InspectorConfig::default()
        };
        for families in [IpFamilies::V4, IpFamilies::V6, IpFamilies::Both] {
            from_root.ip_families = families;
            assert_eq!(refusal(&from_root), None);
        }
        assert_eq!(from_root.source(), NsSource::Iterative);
    }
}
