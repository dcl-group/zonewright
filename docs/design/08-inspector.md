# zonewright design: Inspector

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 8. Inspector

Optional feature `inspector`. It observes DNS; it has no connection to provider clients and holds no
secrets.

### 8.1 Approach

Two earlier implementations exist. One discovers the name servers of a zone through public recursive
resolvers and queries each server through a high-level resolver library. The other resolves
iteratively from the root with its own UDP and TCP transport over a DNS message codec, and accepts
only authoritative answers.

This design takes the query layer of the second and the discovery of the first:

- Queries are sent by the crate's own small transport using `hickory-proto` only for encoding and
  decoding messages. The transport is what makes per-server observation exact: it sees the AA flag,
  the response code and truncation, so "this server is not authoritative for the zone", "refused",
  "no such name" and "no data" are different answers instead of an error string to pattern-match. It
  also removes the resolver library and its dependency tree (a cache crate, a system configuration
  reader) from the build, which lowers the crate's MSRV to that of the core (section 13.1), and ties
  an application that pins or vendors `hickory-*` to one crate instead of three.
- The name servers of a zone are found in one of three ways, which the application chooses
  (`NsDiscovery`): by asking configured recursive resolvers for the zone's NS set and the servers'
  addresses (section 8.3, the default), from a list the application gives, or by following the
  delegations from the root servers (section 8.12). The first design had the first two only. Descent
  from the root cannot see zones that exist only inside an organization, needs a maintained list of
  root servers, does not work in a network that intercepts port 53, and is several times the code;
  and the first callers of this API already knew the zone, which is the question descent answers (an
  application that has only a name asks through `discover_zone_of`, section 8.13). Its advantage is
  independence from any resolver: what it finds is what the delegation says now, not what a
  resolver's cache holds, and no third party learns which zones are inspected. An application asked
  for that on 2026-12-06 (open point 5), and it was added as a third `NsDiscovery`, with the
  discovery through resolvers unchanged and still the default.

No `hickory` type appears in a public signature. Record values are produced by this crate's
normalization, never by a dependency's `Display`.

### 8.2 Public API

The module `zonewright::inspector` is compiled with the feature `inspector`. Its public items, by
source file under `dev/zonewright/src/inspector/`:

- `src/inspector/mod.rs`:
  - `Inspector` with `new`, `name_servers`, `discover`, `discover_zone_of`, `discover_zone_for`,
    `resolve`, `query_server`, `query_recursive`, `observe`, `observe_at`, `wait`, `wait_at`,
    `wait_ready`, `wait_ready_at`, `within` and `with_stop` (section 8.11 for `discover`, the two
    `_at` calls and `within`; section 8.13 for `discover_zone_of` and `discover_zone_for`; section
    8.14 for `resolve`; section 8.15 for `with_stop`).
  - `Question` (`new`), `Answer` (`records`), `Condition`, `Expectation` (`new`,
    `with_txt_boundaries`; field `txt_boundaries`, section 8.6). `Question` and `Expectation` are
    `#[non_exhaustive]` structs with public fields: an application builds them with `new` and reads
    the fields. `Answer::Records` is a `#[non_exhaustive]` variant; `Answer::records` builds one,
    sorted and without duplicates, for an application's tests of its own code. Its field
    `served_txt` holds `TxtStrings` (`value`, `lengths`, `strings()`), the character-strings of each
    TXT record as served (section 8.5); `Answer`'s `PartialEq` does not compare it.
  - `InspectorError` (variants `Config`, `InvalidInput`, `NoNameServers`, `TooManyNameServers`,
    `Timeout`, `Stopped`, each `#[non_exhaustive]`) with `is_retryable`. `Answer::Stopped` and
    `InspectorError::Stopped` are the results of a stop (section 8.15). The errors are produced by
    the inspector only, so they have no public constructors.
- `src/inspector/config.rs`:
  - `InspectorConfig` and its `Default`. Every field carries its default and its range in its
    rustdoc; the limits of the section 8.8 table are the fields `resolvers`, `query_timeout`,
    `ns_cache_ttl`, `max_servers`, `discovery_timeout`, `max_questions`, `max_questions_per_round`
    and `max_cname_links`; `root_unreachable_ttl` is the setting of section 8.12; `servfail_retries`
    is the repeat after SERVFAIL of section 8.6; `report_no_route` is the report of a question that
    cannot be sent, `NotAsked::NoRoute` (section 8.4).
  - The constants `InspectorConfig::QUESTIONS_CEILING`,
    `InspectorConfig::QUESTIONS_PER_ROUND_CEILING`, `InspectorConfig::QUESTIONS_IN_FLIGHT`,
    `InspectorConfig::CNAME_LINKS_CEILING` and `InspectorConfig::SERVFAIL_RETRIES_CEILING`.
  - `PUBLIC_RESOLVERS`, `ROOT_SERVERS`, `NsDiscovery` (variants `Recursive`, `Static`, `Iterative`,
    and the constructor `from_root`), `NsSource`, `IpFamilies`.
  - `NameServer` (`new`, `query_addr`), `NotAsked`, `AddressRefusal`. `NotAsked`, `AddressRefusal`
    and `NsSource` have `as_str` and `Display`.
- `src/inspector/discovery.rs`:
  - `Discovery` (`zone`, `servers`, `source`, `from_delegation`, `into_servers`; no public
    constructor) and `DiscoveryFailure`, the `cause` field of `InspectorError::NoNameServers`.
- `src/inspector/wait.rs`:
  - `WaitOptions` (`new`, and the constant `WaitOptions::MIN_INTERVAL`), `ServerReport`, `Report`.
    The default and the range of `interval` and `jitter_percent` are in their rustdoc. `Report` has
    the fields `source`, an `NsSource`, `deadline_reached` (section 8.11) and `from_delegation`
    (section 8.12), and `no_route_ignored` (section 8.6); `ServerReport` has `servfail_retries`, the
    repeats after SERVFAIL sent to the server in the last round (section 8.6).
- `src/inspector/within.rs`:
  - `Within` (`Clone`) with `with_stop`, `is_stopped`, `remaining`, `name_servers`, `discover`,
    `discover_zone_of`, `discover_zone_for`, `resolve`, `query_server`, `query_recursive`,
    `observe`, `observe_at`, `wait`, `wait_at`, `wait_ready` and `wait_ready_at`, and
    `impl crate::dns01::CnameLookup for Within<'_>`.
- `src/inspector/chain.rs`:
  - `Resolution` (`name`, `answers`, `servers_agree`), `ChainLink` (`zone`, `source`,
    `servers_agree`) and `ChainEnd`, the result of `resolve` (section 8.14). They are produced by
    the inspector only and have no constructors.
- `src/inspector/cname.rs`: `impl crate::dns01::CnameLookup for Inspector`.

Not stated in the rustdoc:

- `AddressRefusal` is the reason set of step 4 of section 8.3.

All durations are `std::time::Duration`. Strings in `Answer::Failed` and in the error details are at
most 512 bytes without control characters.

`InspectorError::is_retryable` answers whether repeating the same call later can succeed without a
change of the configuration, the request or the zone's delegation:

| Variant              | Retryable                                                                       |
| -------------------- | ------------------------------------------------------------------------------- |
| `Config`             | no: the configuration has to change                                             |
| `InvalidInput`       | no: the request has to change                                                   |
| `NoNameServers`      | yes, unless the cause is `NotDelegated`; failures are not cached (but see 8.12) |
| `TooManyNameServers` | no: the delegation or the limits have to change                                 |
| `Timeout`            | yes, unless the report holds a server that was waited for and is not asked      |
| `Stopped`            | yes: the application stopped the call (section 8.15)                            |

`NoNameServers` carries, beside the detail for a person, a `cause` for code, a `DiscoveryFailure`,
`remembered`, which is `Some(age)` when the call asked nothing because the inspector remembered that
the root was found unreachable that long ago (section 8.12, off by default) and `None` for a failure
the call established itself, and `answered_unlike_a_root`, which with `RootUnreachable` says that a
root address answered with a message a root server does not send, as opposed to silence (section
8.12). Its `zone` is the zone asked for, or the name given to `discover_zone_of` while the zone of
that name is not known:

| Cause             | Produced by             | Meaning                                                                                            |
| ----------------- | ----------------------- | -------------------------------------------------------------------------------------------------- |
| `TimedOut`        | every discovery         | `discovery_timeout` passed, or the deadline of a call made through `Inspector::within`             |
| `RootUnreachable` | discovery from the root | no root server gave a referral or an authoritative answer (section 8.12)                           |
| `NotDelegated`    | discovery from the root | a server answered with authority that the name does not exist, has no NS set or is a CNAME         |
| `Other`           | every discovery         | anything else: no resolver returned an NS set, an address lookup failed, a value could not be read |

With discovery through resolvers `NoNameServers` is also what a name that is not a delegated zone
produces, every time; the error does not tell that from a resolver that did not answer (the cause is
`Other` for both, since a resolver's negative answer is not the zone's authority speaking), so an
application bounds its repeats. Discovery from the root does tell them apart: `NotDelegated` is an
authoritative answer, and it is the one cause that is not retryable. A `Timeout` is not retryable
when a later wait cannot succeed either: with `ignore_unaskable_name_servers` off, when any row of
the report is a server that is not asked; with it on, when every row is. The rule reads the report
and nothing else, so it describes the servers that wait started with.

A server that is not asked is a row, not an omission. `observe` gives it an `Answer::NotAsked` per
question and sends nothing to it; `wait` gives it a `ServerReport` whose answers are
`Answer::NotAsked`, whose `satisfied` is false and whose `first_satisfied_after` is `None`, so
"every server agrees" cannot hold while it exists: the wait runs to its timeout and the report in
`InspectorError::Timeout` says why. That is the default. With
`WaitOptions::ignore_unaskable_name_servers` set, the servers that are not asked are left out of the
condition (section 8.6); their rows stay in the report unchanged, and `Report::unaskable_ignored`
counts them (it is 0 when the option is off). `observe` gives no verdict, so the option does not
apply to it. `query_server` takes a socket address, not a `NameServer`; a server that is not asked
has no `query_addr` to pass, and an address given to `query_server` is the caller's choice, like a
static list.

### 8.3 Name-server discovery

Three ways, chosen by `InspectorConfig::discovery`: through the resolvers and from a static list
(this section), and from the root (section 8.12), which replaces steps 1 and 3 below by its own and
shares steps 2 and 4 to 7. Whichever way found a list is its `NsSource`, which `Inspector::discover`
returns with the list and a `Report` repeats (section 8.11).

`NsDiscovery::Recursive`, for a zone:

1. Ask each resolver in order, one at a time, for `zone NS` with recursion desired. Use the first
   answer that contains at least one NS record whose owner is the zone itself; records with any
   other owner are ignored. A negative answer, an empty answer or a failure moves on to the next
   resolver. If no resolver yields a set: `NoNameServers`. `discover` and the calls that take a zone
   do not look for the zone: the name given must be its apex. A caller that has a name and not the
   apex uses `discover_zone_of`, which finds the zone first and then runs these steps for it
   (section 8.13).
2. If the set has more than 16 distinct NS names: `TooManyNameServers`, before any address lookup.
3. For each NS name, ask for `A` and/or `AAAA` according to `ip_families`, taking the answers of the
   first resolver that answers; a negative answer (NODATA, NXDOMAIN) is an answer, a referral
   (section 8.4) is not. At most 8 of these lookups run at a time. At most 8 addresses per name and
   family are used; more is `TooManyNameServers`. When no resolver answers for a name and family (a
   lookup failure, as opposed to an answer that there is no address), the addresses of that name are
   not established: `NoNameServers`, naming the NS name. An NS value or an address that cannot be
   read makes that resolver's NS answer unusable (step 1) or fails the discovery with
   `NoNameServers` (step 3); nothing is skipped.
4. Apply the address policy. It follows the IANA special-purpose address registries for IPv4 and
   IPv6 (both as updated 2025-10-09) and the IPv6 address space registry; the reason is an
   `AddressRefusal`:
   - Always refused: unspecified (`0.0.0.0/8`, `::`), loopback, link-local, multicast, `240.0.0.0/4`
     with the limited broadcast address, `192.0.0.0/24` (IETF protocol assignments) except
     `192.0.0.9` (PCP anycast, RFC 7723) and `192.0.0.10` (TURN anycast, RFC 8155), which the
     registry marks globally reachable, `192.88.99.0/24` (deprecated 6to4 relay anycast),
     `198.18.0.0/15` (benchmarking), IPv4-mapped `::ffff:0:0/96` and IPv4-compatible `::/96`
     whatever IPv4 address they carry, every other IPv6 address outside the global unicast space
     `2000::/3` except the two translation prefixes below (this covers `100::/64`, `100:0:0:1::/64`,
     `5f00::/16`), and the parts of `2001::/23` the registry does not mark globally reachable
     (`2001:2::/48`, `2001:10::/28` and the unassigned rest; `2001:1::1` to `::3`, `2001:3::/32`,
     `2001:4:112::/48`, `2001:20::/28` and `2001:30::/28` are accepted). The IPv4-mapped block is
     marked neither a destination nor globally reachable: an AAAA record holding one names an IPv4
     host as if it were an IPv6 server, which a dual-stack socket would reach over IPv4 outside the
     configured families. The IPv4-compatible form is deprecated (RFC 4291 section 2.5.5.1). Both
     are refused also for a global IPv4 address.
   - Refused unless `allow_private_addresses` is set: private use (RFC 1918), shared (RFC 6598),
     unique-local (RFC 4193), the deprecated site-local `fec0::/10`, and the local-use translation
     prefix `64:ff9b:1::/48` (RFC 8215), which the registry marks forwardable but not globally
     reachable.
   - IPv6 forms that route to an embedded IPv4 address get the IPv4 rules for that address: the
     NAT64 well-known prefix `64:ff9b::/96`, 6to4 `2002::/16`, Teredo `2001::/32` (the server
     address and the de-obfuscated client address), and an ISATAP interface identifier
     (`0:5efe:a.b.c.d`; the universal/local and group bits of its first octet are free, so
     `100:5efe:`, `200:5efe:` and `300:5efe:` count too; RFC 5214 section 6.1) under any global
     prefix other than Teredo's, whose last 64 bits are flags, a port and the client address rather
     than an interface identifier.
   - Accepted on purpose, although the registries mark them not globally reachable: the
     documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`,
     `3fff::/20`). They are routed nowhere, so a query to them times out and satisfies nothing; they
     cannot point the process at a host of its own network; and test fixtures use them.

   The default is to refuse private addresses: the answers of a discovered server end up in reports,
   and a zone's NS records should not be able to point this process at hosts inside its own network.
   A deployment whose authoritative servers are internal sets the option or uses a static list (open
   point 16).

5. Each usable address becomes a `NameServer` on port 53; an address seen under an earlier NS name
   is not repeated. A server that cannot be asked is kept as a `NameServer` with `not_asked` set,
   because leaving it out would let a wait succeed without it: each refused address is one entry
   with its address and `NotAsked::AddressRefused(reason)`, also when the same name has other,
   usable addresses; an NS name for which the resolvers answered that it has no address in the
   configured families (NODATA or NXDOMAIN for every family asked) is one entry without an address
   and with `NotAsked::NoAddress`. Each such entry is logged at `WARN`. This holds also when no
   server of the zone can be asked. Another `ip_families` choice, the option or a static list makes
   such a server askable. More than `max_servers` entries, those not asked included:
   `TooManyNameServers`. The list is never truncated, because success means "every server", and a
   silently shortened list would turn that into "some servers".
6. Steps 1 to 5 together are bounded by `discovery_timeout`; when it passes, the result is
   `NoNameServers` with a detail that says so. With three resolvers and both families that is at
   most 3 + 16 × 2 × 3 questions, each bounded by `query_timeout` as well (the default `ip_families`
   is `V4`, which halves the address lookups).
7. The result is cached per zone for `ns_cache_ttl`, at most 256 zones (the oldest entry is
   evicted). Only a complete list is cached, entries that are not asked included; failures, and
   whatever a failed discovery found before it failed, are not. The one exception is turned on by
   the application and holds no list: discovery from the root can remember that the root was
   unreachable (`root_unreachable_ttl`, section 8.12). Concurrent discoveries of one zone are not
   merged; each is bounded on its own. Discovery from the root also remembers the delegations it
   followed below the top-level domains (section 8.12, "Delegations remembered between
   discoveries"); that memory holds no list and no failure, and a list found through it is stamped
   no later than the oldest delegation it rests on.

`NsDiscovery::Static` uses the given list as is, without the address filter and without the cache:
the application chose those addresses. For `discover` it asks nobody; `discover_zone_of` asks the
servers of the list which zone a name belongs to (section 8.13). It serves hidden primaries,
split-horizon setups and tests. More entries than `max_servers`, or an entry that is not asked (no
address, or `not_asked` set), is `InspectorError::Config`.

The addresses the application configures, `resolvers` and the static list, are not subject to the
address policy of step 4: loopback, link-local and private addresses are accepted, which is what a
local resolver, an internal name server and the tests need. Three things are refused at construction
with `InspectorError::Config`, because none of them can be the address of one server and each is
more likely a typing error or an unset value than a choice: port 0, the unspecified address
(`0.0.0.0`, `::`) and a multicast address, each also as an IPv4-mapped IPv6 address. Before, such an
address was accepted and every question to it failed or timed out, one `query_timeout` at a time. On
some systems a datagram to `0.0.0.0` reaches the host itself; a resolver on the same host is
configured as `127.0.0.1` or `::1`. `query_server` takes its address per call and checks nothing: an
address that cannot be asked is an `Answer::Failed` or an `Answer::Timeout` there.

### 8.4 Queries

- UDP first, with EDNS and a 1232-octet payload size. A truncated answer is repeated over TCP, also
  when the truncated UDP message cannot be decoded (a datagram with the query's ID and the QR and TC
  flags). A TCP answer with the TC flag is a failed query: it is incomplete and there is no larger
  transport. A `FORMERR` answer to a query with EDNS is repeated once without EDNS.
- A question is sent at most twice over UDP. The second datagram carries no EDNS and an ID of its
  own, and goes out when the server answers the first one with `FORMERR` or when half of
  `query_timeout` has passed without an acceptable answer, whichever comes first; there is no third
  datagram, also not at half time after a `FORMERR`. The half-time datagram covers a datagram lost
  on the way and a server, or a firewall in front of it, that drops queries with EDNS without
  answering. Either used to cost the whole `query_timeout` and end in `Timeout`, which `wait`
  repaired in its next round and `observe`, `query_server`, `query_recursive`, discovery and the
  CNAME lookup did not. Once the second datagram is out, an acceptable answer to either datagram is
  the answer, whichever arrives first: a late answer to the first one is as good as any. One answer
  is not: a `FORMERR` to the first datagram says only that the server does not take EDNS, so it
  closes the first query (nothing more is accepted for its ID) and the answer to the second one is
  waited for. A truncated answer sends to TCP the query it answers, with that query's ID: for the
  second datagram that is the query without EDNS, whose answer over UDP is cut at 512 octets; TCP
  has room for the whole rrset in either form, and the server is asked in the form it answered.
- Every question uses a new UDP socket, bound to the wildcard address with a port chosen by the
  operating system and connected to the server, and closed when the question is answered, goes to
  TCP or times out. Both datagrams of a question leave from that socket. Sockets are not pooled or
  reused, so neither a source port nor an ID is shared between questions. A TCP retry opens its own
  connection, after the UDP socket is closed.
- Message IDs are the ones `hickory-proto` assigns to a new query: 16 bits from the `rand` crate's
  thread-local generator, a cryptographically strong generator seeded from the operating system.
  `fastrand` is not used for anything an off-path attacker would have to guess. The ID of the second
  datagram is drawn the same way and differs from the first one's (in the one draw in 65536 that
  repeats it, the complement is used): on one socket the ID is what tells the two answers apart.
- A UDP datagram is accepted only from the queried address and only if it carries the ID of a query
  of the question that is open and the question (name compared case-insensitively); others are
  ignored until the timeout. A decodable answer with such an ID and the TC flag but without a
  question section is accepted too: over UDP it only sends the question to TCP, where the answer is
  checked in full. While both queries are open, in the second half of the timeout at most, two IDs
  are accepted on the one port; that doubles what a sender off the path has to hit by chance, as it
  does for any resolver that sends a question again.
- `query_timeout` bounds the whole question to one server, all of the above included. The moment of
  the second datagram is a fixed half of it (`RESEND_AFTER_DIVISOR` in `exchange.rs`), not a
  setting: the second datagram then has as long for its answer as the first one had alone.
- To a name server: recursion not desired. The answer is classified as follows. Response code
  REFUSED or SERVFAIL: the variant of that name. Any other code than NOERROR and NXDOMAIN: `Failed`.
  AA not set: `NotAuthoritative`. Records of the asked type owned by the asked name: `Records`, or
  `Failed` when the response code is NXDOMAIN (a contradiction that must not read as absence). No
  such records but a CNAME owned by the asked name (and the question was not for CNAME): `Cname`,
  whatever the response code (section 8.9). Otherwise `NxDomain` for NXDOMAIN and `NoData` for
  NOERROR.
- AA without the flag, for a static list only (`accept_static_without_aa`, off by default; asked for
  by an application whose test DNS server answers correctly but never sets AA). In a round over
  `NsDiscovery::Static` an answer without AA is then classified by its content as above, with one
  exception: a referral — an empty answer section with NS and no SOA in the authority section —
  stays `NotAuthoritative` whatever the response code, so that a delegation never reads as "no such
  data" (RFC 2308, sections 2.1 and 2.2.1). With the option on, a recursive resolver put into the
  static list is believed; that is the application's choice, like the list itself. Discovered
  servers always need AA, and so does `query_server`, whatever the address.
- To a resolver: recursion desired; AA is not required. A CNAME chain inside the answer is followed
  within the answer (at most 8 links, loops rejected) to the records of the asked type. A referral
  without AA (the shape above) is `Failed`, whatever the response code: a resolver asked to recurse
  that answers with a delegation did not recurse, and its answer must not read as absence. Where
  resolvers are asked in turn (discovery, section 8.3) the next one is asked; in the CNAME lookup
  (section 8.7) it is a missing vote. A referral with AA is read by its content, as from a name
  server.
- A question that cannot be sent at all is told apart from one that is not answered. It cannot be
  sent when opening the UDP socket for the address family fails with `EAFNOSUPPORT` (the host does
  not support the family), or when connecting that socket or sending the first datagram fails with
  `ENETUNREACH`, `EHOSTUNREACH` or `ENETDOWN` (`ErrorKind::NetworkUnreachable`, `HostUnreachable`,
  `NetworkDown`): the host has no route to the network or the host of the address, or its network is
  down. These are errors of the host, returned before anything leaves it; an IPv6 address on a host
  without an IPv6 default route gives `ENETUNREACH` at the connect. The standard library has no
  `ErrorKind` for `EAFNOSUPPORT`, so it is recognized by its number on the targets where the number
  is known (the values of the `libc` crate for Linux, Android, the BSDs and Apple, `WSAEAFNOSUPPORT`
  for Windows); elsewhere it stays an ordinary network failure. An error after the first datagram
  left (sending the second one, receiving, the TCP retry) is never read this way, because the server
  may have received the question: an ICMP error that a connected UDP socket reports on a later call
  says that something on the path refused it, not that the host could not send. A host with a route
  whose packets are lost further on cannot be told from a silent server and gets `Timeout`. The
  transport reports the case as `Failure::Unsendable` with the text a network failure has; by
  default the answer is `Failed` with that text, exactly as before. With
  `InspectorConfig::report_no_route` (off by default) a question of a round (`observe`,
  `observe_at`, `wait`, `wait_at`, the links of `resolve`) that cannot be sent is
  `NotAsked(NotAsked::NoRoute)` instead; discovery, `query_server` and the resolvers keep `Failed`.
  The server keeps its `NameServer` value (`not_asked` stays `None`): whether a question can be sent
  is known only when one is, and it can change between rounds.
- The inspector does not validate DNSSEC and does not use DoT or DoH.

### 8.5 Values

Answer records are converted to `RecordData` through the typed constructors and `from_wire` of
section 4: fields are taken from the decoded message for the types whose names the codec
decompresses (NS, CNAME, PTR, MX, SOA, SRV), and the raw RDATA goes through `RecordData::from_wire`
for everything else, including types the codec does not know. Names in the RDATA of other types are
not decompressed: for types not defined in RFC 1035 a sender must not compress them (RFC 3597
section 4; RFC 6672 section 2.5 for the DNAME target), so a compression pointer in a DNAME target is
a syntax error. TXT character-strings are concatenated as bytes; nothing is lossily converted to
UTF-8. Names inside RDATA become `TargetName` values, for which every valid wire name has a text
form, so an unusual target does not fail. Only RDATA that is malformed for its type makes the answer
`Failed`.

The result compares directly with what a provider client returns for the same record, which is the
point of section 4.

How a TXT record was cut into character-strings is not part of its value (section 4.4), but an
application that diagnoses a zone may want to see it. `Answer::Records` therefore carries
`served_txt`: for an answer of type TXT, one `TxtStrings` per record of the answer in the order the
server sent them, a value sent twice included, each with the value (the same `RecordData` as in
`records`) and the length of each of its character-strings as served. It is empty for every other
type and for an answer built with `Answer::records`. It takes no part in comparing answers: the
`PartialEq` of `Answer` compares `ttl` and `records` of `Records` and ignores `served_txt`. In the
default, joined reading no condition reads it, so a value served as `"ab" "cd"` and one served as
`"abcd"` are the same value in every answer, wait and comparison with a provider's value, as before
the field existed.

`TxtStrings::strings()` gives the record as the `CharacterStrings` it was served in: the value's
data cut at the served lengths (the default split of the value where the lengths do not add up to
its data, which a decoded RDATA never produces). Its `to_data` is the record's value in the kept
reading (section 4.4), which compares directly with a value a provider client read with
`TxtBoundaries::Kept`. An expectation asks for that reading with `with_txt_boundaries` (section
8.6); that is the one place `served_txt` takes part in a verdict.

"Any type" includes the ones a zone check reads. `tests/inspector.rs` reads TXT, A, AAAA, MX, CNAME,
SRV, CAA, NS and TLSA through `observe` and compares each value with what `RecordData::parse` gives
for the record's text, reads DS at the servers of the parent zone (section 8.13) and compares it
with `Ds::to_data` and with its generic form, and reads PTR and NS in zones under `in-addr.arpa` and
`ip6.arpa`, whose owner names are ordinary names to the inspector (a zone `2.0.192.in-addr.arpa`, a
name of 34 labels under `ip6.arpa`), from a name server and through a resolver.

### 8.6 Expectations and the wait loop

An expectation holds at a server according to its answer:

| Condition                  | Holds when the answer is                                         |
| -------------------------- | ---------------------------------------------------------------- |
| `Present(values)`          | `Records` containing every value                                 |
| `Exact(values)`, non-empty | `Records` whose set equals `values`                              |
| `Exact([])`                | `NoData` or `NxDomain`                                           |
| `Absent(values)`           | `NoData`, `NxDomain`, or `Records` containing none of the values |

`Cname`, `Refused`, `ServFail`, `NotAuthoritative`, `Timeout`, `Failed` and `NotAsked` satisfy
nothing. In particular an unreachable server never counts as "the value is absent", and it is not
skipped: a resolver elsewhere may ask exactly that server. Expected values must be canonical; a
non-canonical value is `InvalidInput`. `Present` and `Absent` need at least one value.

An expectation states the reading its TXT values are compared in, `Expectation::txt_boundaries`
(section 4.4). `Expectation::new` gives `TxtBoundaries::Joined`: a served record is its joined
value, whatever strings it was served in, as before the field existed. `with_txt_boundaries(Kept)`
compares each served record as its strings: the records of a `Records` answer are replaced, for the
verdict only, by `served_txt`'s `strings().to_data()` (sorted, without duplicates), and the
condition holds against those; an answer without served strings (one built with `Answer::records`)
is read as its records, each the default split of its value. A joined expectation holding a TXT
value whose strings are not the default split (`CharacterStrings::is_default_split`, a value built
with `CharacterStrings::to_data`) is `InspectorError::InvalidInput` before any query: a server's
answer is read joined there, so the value could never be seen. For a question of another type both
readings are the same.

`wait`:

1. Validate: 1 to `max_questions` expectations, every name within the zone, `interval` at least
   `WaitOptions::MIN_INTERVAL` (1 s; with the largest jitter the shortest pause is 500 ms; a round
   can ask up to `max_questions_per_round` questions of servers the application does not run),
   jitter at most 50, the expected values valid. All of this happens before discovery, so an invalid
   request sends nothing. Discover the servers.
2. A round asks every server that is asked every question, at most 128 questions at a time (each
   bounded by `query_timeout`, each holding one socket), evaluates the expectations and builds the
   report, with a row for every server that is not asked (section 8.2). With `servfail_retries` set,
   a question answered SERVFAIL is asked again within the round (below).
3. If every server satisfies every expectation in this round: `Ok(report)`. With
   `ignore_unaskable_name_servers`, "every server" is every server that is asked, and at least one
   server must be asked: a zone none of whose servers can be asked never succeeds and runs to the
   timeout. Only a server that is not asked for a reason known before any query (`NotAsked`) is left
   out; a server that was asked and timed out, refused, failed or disagreed always counts. A success
   with servers left out is logged at `WARN` with their number. The option exists for zones such as
   one with an IPv6-only name server observed over IPv4; it is off by default because a resolver
   elsewhere may ask exactly the server that was left out. With `report_no_route` on as well
   (section 8.4), the option also leaves out, round by round, a server none of whose questions in
   that round could be sent (every answer `NotAsked(NoRoute)`), and `Report::no_route_ignored`
   counts them in the last round. A server with an address in each family and a route for one of
   them is waited for at that address, so a wait over `IpFamilies::Both` on a host without IPv6 is
   decided by the IPv4 addresses. A server some of whose questions could be sent is not left out. It
   is a second opt-in rather than a wider `ignore_unaskable_name_servers` because an application
   that already turned that option on was told that only servers known before any query to be
   impossible to ask are left out; widening it would let its waits succeed where they failed before.
4. If the time since the start is at least `timeout`: `Err(Timeout { report })`.
5. Sleep `interval`, varied uniformly by ±`jitter_percent`, but not past the deadline; go to 2. If
   less time is left than the shortest pause the jitter allows (`interval` less `jitter_percent`),
   the pause is not cut below it: no further round runs, and the result is `Err(Timeout { report })`
   with this round's report.

Properties: at least one round runs even with a zero timeout; no pause is shorter than `interval`
less the jitter, so never shorter than 500 ms; the last round starts no later than `timeout` after
the start (possibly up to one shortest pause earlier), so the call returns within `timeout` plus one
round (at most `ceil(servers × questions / 128) × query_timeout`) plus discovery; every round asks
every server again, so a server that had the value and lost it is seen (the earlier implementation
stopped asking a server once it was satisfied, which is acceptable only for a value that is about to
be consumed). A wait for several zones is several calls, which the application may run concurrently.

#### Repeating a question after SERVFAIL

`InspectorConfig::servfail_retries`, default 0, at most 3 (`SERVFAIL_RETRIES_CEILING`). Decided by
the maintainer on 2026-12-07 as a setting that is off by default (decision 130 of section 13.3):
during the live verification one provider's authoritative servers answered SERVFAIL to 10 to 25
percent of the questions while answering the others correctly, and a wait that needs every server to
agree in one round kept missing although each server was right most of the time. With servers that
fail independently, the chance that a round of `n` questions is free of SERVFAIL falls as
`(1 - p)^n`; one repeat makes the failure of a question `p²`.

Within one round, a question a server answers with SERVFAIL is asked again at that server, at once,
up to `servfail_retries` times, until the answer is something else. The rules:

- The rounds of `observe`, `observe_at`, `wait`, `wait_at` and the links of `resolve` (which runs
  `observe_at` per link), also through `Within`. Not discovery, `query_server`, `query_recursive` or
  the CNAME lookup. Discovery already moves on to the next resolver, root or server of a cut when
  one fails, has its own bounds (160 questions from the root, `discovery_timeout`) that repeats
  would spend, and does not need every server to agree. A resolver's SERVFAIL is usually its own
  failure to reach the zone, which it may cache (RFC 9520), so an immediate repeat seldom helps.
  `query_server` is one question to an address of the caller's choice, which the caller repeats as
  it likes.
- Only SERVFAIL. A timeout already has the half-time datagram of section 8.4; REFUSED,
  `NotAuthoritative` and the other answers are statements a repeat in the same moment would not
  change.
- At once, without a pause. The failures observed were independent from one question to the next; a
  pause would spend the question's time (next item) with nothing to show that it helps, and a server
  that keeps failing is asked again in the next round, after `interval`.
- To the same address and no other. A server that is not asked is not asked by a repeat either, so
  the address policy holds as before. Each repeat is a question of its own (a new socket, a new ID,
  its own `DEBUG` event), and it holds the place of its question among the 128 in flight.
- The question and its repeats share one `query_timeout`, counted from the first question, and the
  deadline of `Within`: no repeat is sent once either has passed, and a repeat is cut when either
  passes. The bound of a round, `ceil(asked servers × questions / 128) × query_timeout`, and with it
  the bound of a wait and every budget of `Within`, are therefore the same as without the setting.
  The cost is that a repeat after a slow SERVFAIL has less time than a question of its own.
- The answer of the row is that of the last repeat. A repeat that has no answer in the time left
  (`Timeout`) leaves the SERVFAIL as the answer: that is what the server said, and a timeout would
  hide it.
- `ServerReport::servfail_retries` counts the repeats sent to a server in the last round of a wait,
  so an application sees that a satisfied server needed them. `observe` returns its rows as pairs
  and has no place for a count; the setting applies to it all the same.

The load: a server that answers SERVFAIL to everything is asked each question up to
`1 + servfail_retries` times per round, so a round sends up to four times `max_questions_per_round`
questions at the ceiling, all the repeats to servers that answered SERVFAIL. With the setting at 0
the round asks each question once, as before; a unit test counts the questions.

### 8.7 CNAME lookup by quorum

`Inspector` implements `dns01::CnameLookup` over the resolvers. It asks all of them for the CNAME of
the name at the same time, at most 16 questions, and counts their answers in the order of the
configuration until two agree (or until all have answered, if fewer than two are configured). A
resolver may appear only once in the configuration (`Config` error otherwise), so one resolver
cannot make a quorum alone. The check compares the address in canonical form, the port and, for
IPv6, the scope: an IPv4-mapped IPv6 address is its IPv4 address, as in the address check of section
8.3, so `192.0.2.1:53` and `[::ffff:192.0.2.1]:53` are one resolver listed twice. Compared as
written, the two passed as two resolvers and reached one server. The static name-server list has no
such rule and needs none: a server listed twice there is asked twice and has to satisfy the
expectations twice, which decides nothing in its favor.

What one resolver's answer counts as:

- A CNAME record owned by the asked name is a vote for its target; a negative answer (NODATA,
  NXDOMAIN) is a vote for "no CNAME". A CNAME record with another owner is not looked at.
- An answer that cannot be read, or that holds two CNAME records with different targets, is
  unusable: when it is counted, the lookup ends with an error that names the resolver. It is not
  treated as a missing vote, and the resolvers that agree do not outvote it. Decided by the
  maintainer on 2026-11-24 (decision 93 of section 13.3): a malformed answer can be a sign of
  tampering, and the lookup decides where a challenge is published, so it fails closed; the cost is
  that one resolver that answers nonsense fails the lookups it is counted in until it is taken out
  of the configuration.
- Everything else is no vote, and no error by itself: the resolver is passed over. A referral
  without AA is among it (section 8.4): the resolver did not recurse.

An answer that cannot be read is an answer the transport took for the answer to the question and
could not decode (decision 100):

- over UDP, a datagram from the resolver's address with the ID of a query that is out which does not
  decode as a message, unless it carries the TC flag, or which is larger than 4096 octets (it is not
  decoded at all);
- over TCP, the message on the connection of the query which does not decode;
- over either, a message whose answer section is not what its header announces, or a CNAME record
  owned by the asked name whose RDATA is malformed for its type. The last is reached at the level of
  the message today: the DNS library refuses a whole message that holds a CNAME record with
  malformed RDATA, so the transport reports it as a message that does not decode, and the
  classification of a single record with malformed data (`cname_at` in `answer.rs`) is a defense
  that no answer on the wire reaches for a CNAME. It stays for the case that the library passes such
  a record on, and it is tested with a record built by hand; the integration test of a malformed
  CNAME runs the message path.

The transport keeps these apart from its other failures (`Failure::Unreadable` in `exchange.rs`),
and the classification passes the distinction to the lookup beside the public `Answer`, which is
`Failed` for all of them as before (`Classified` in `answer.rs`); the public type does not change.

No vote is:

- a timeout, and what the transport ignores on the way to it (section 8.4): a datagram from another
  address, with an ID no open query has, or with another question. Counting such a datagram would
  let a sender off the path end a lookup without having to guess the ID of a query;
- a truncated UDP answer, which is asked again over TCP, and a TCP answer that is itself truncated
  or does not carry the ID and the question of its query. Neither was accepted as the answer: the
  first is incomplete by the server's own statement, the second answers something else;
- a network error, and a response code other than NOERROR and NXDOMAIN (SERVFAIL, REFUSED, any
  other). A refusal is readable and says nothing about the name;
- an NXDOMAIN answer that holds a CNAME record of the asked name. It is `Failed` (section 8.4), it
  contradicts itself, and it was read; it stays a missing vote as it was.

The counting rule. The resolvers are taken in the order of the configuration, and a resolver is
counted only once every resolver before it is known (answered, failed or timed out). Going down the
list: a resolver without a vote is passed over; an unusable answer ends the lookup with an error;
the first vote is noted; a second vote that agrees with it is the result; a vote that differs from
it is an error at once ("the resolvers disagree"), never a majority. When the list ends before two
votes agree, the error says how many resolvers answered. The lookup returns as soon as this walk
reaches a result, and the questions still under way are dropped.

The rule makes the result a function of what the resolvers answer and of their order in the
configuration, not of which answer arrives first: it is the result of asking the resolvers one after
another, which is how the lookup worked before, for every set of answers. What a resolver behind the
deciding one answers changes nothing, also when its answer arrived first and is a different vote or
unusable; it was not asked at all before. Counting in the order of arrival would stop sooner when an
early resolver is slow, and would make the same answers give a target on one run and "the resolvers
disagree" on the next.

Time. Every question is bounded by `query_timeout` and all start together, so a lookup takes at most
one `query_timeout`, however many resolvers do not answer; asked one after another, every silent
resolver ahead of the quorum added a `query_timeout`, up to 16 of them per lookup and per link of a
chain. The lookup waits for a slow resolver only when that resolver is among those that decide: with
three resolvers of which the third is silent, two agreeing answers return at once; with the first
one silent, the lookup takes one `query_timeout`, as before.

One resolver's cache or one tampered answer therefore cannot redirect a challenge on its own. A
target that is not a valid `DomainName` cannot be an owner name the challenge could be written at;
it is reported as a lookup error.

### 8.8 Bounds

| Bound                                       | Value                                                                                  |
| ------------------------------------------- | -------------------------------------------------------------------------------------- |
| NS names of one zone                        | 16                                                                                     |
| Addresses per NS name and family            | 8                                                                                      |
| Servers per zone, those not asked included  | `max_servers`, default 32                                                              |
| Time for one discovery                      | `discovery_timeout`, default 10 s                                                      |
| Concurrent address lookups during discovery | 8                                                                                      |
| Expectations or questions per call          | `max_questions`, default 32, at most 256                                               |
| Questions per round                         | asked servers × questions ≤ `max_questions_per_round`, default 1024, at most 8192      |
| Repeats of a question after SERVFAIL        | `servfail_retries`, default 0, at most 3, within the question's `query_timeout`        |
| Network exchanges per round                 | at most 3 × (1 + `servfail_retries`) × `max_questions_per_round`                       |
| Time for one round                          | at most `ceil(max_questions_per_round / 128) × query_timeout`; 24 s with the defaults  |
| Questions of a round in flight at once      | 128                                                                                    |
| Pause between rounds                        | `interval` ≥ 1 s, ± up to 50 % jitter                                                  |
| Network exchanges per question              | 3 (a datagram with EDNS, one without, one TCP exchange)                                |
| Sockets per question                        | one new UDP socket for both datagrams, then one new TCP connection; one open at a time |
| Time per question                           | `query_timeout`, default 3 s                                                           |
| Root hints                                  | at most 32                                                                             |
| Questions of one discovery from the root    | 160, one at a time                                                                     |
| Nested lookups of a name server's address   | 2 (a server without glue whose own lookup meets another one)                           |
| NS names read from one referral             | 16; at most 8 glue addresses per name                                                  |
| CNAME links (in an answer, in a chain)      | 8, with loop detection                                                                 |
| CNAME links followed by `resolve`           | `max_cname_links`, default 8, at most 16, with loop detection                          |
| Labels climbed to find the zone of a name   | 8, and only from a CNAME or a negative answer without a SOA                            |
| Root servers waited for in one walk         | 2 that do not answer; those that answer something unusable are all asked               |
| Cached zones of names                       | 256                                                                                    |
| Questions of one CNAME lookup               | one to every resolver, at most 16, all at once                                         |
| Time for one CNAME lookup                   | `query_timeout`                                                                        |
| Message size                                | 4096 octets UDP, 65535 TCP                                                             |
| Cached zones                                | 256                                                                                    |

The two question limits are settings (decided by the maintainer on 2026-11-15, for an application
that waits for about a hundred names of one zone in one call). The per-round limit is a setting of
its own rather than `max_servers × max_questions`, so that every earlier configuration behaves as
before, also one with `max_servers` above 32; its ceiling is 256 × 32. The number of questions in
flight stays 128, so a larger round takes longer rather than opening more sockets. The limits bound
the load on name servers the application does not run, which is why they have ceilings at all.

### 8.9 Decisions made in the implementation

Points this section left open, as implemented:

- An NXDOMAIN answer that carries a CNAME for the asked name is reported as a CNAME answer, not as
  absence (RFC 6604): the name exists. `Absent` and an empty exact set therefore never hold for it.
  This holds for answers from a name server. In the CNAME lookup, which asks for the CNAME itself,
  such an answer contradicts itself and is `Failed`, a missing vote (section 8.7). Where a chain
  inside a resolver's answer is followed (`query_recursive` and the address lookups of discovery,
  section 8.4), the response code describes the last name of the chain (RFC 6604), so a chain that
  ends at a name that does not exist is `NxDomain`, and one that ends at a name without the asked
  type `NoData`, both about that last name. The waits never follow a chain.
- An error answer without a question section is accepted when its ID matches the query; otherwise a
  FORMERR answer to an EDNS query could never trigger the retry without EDNS. The same holds for a
  NOERROR answer with the TC flag, which otherwise would end in a timeout instead of the TCP retry.
- A UDP reply that cannot be decoded or exceeds the size bound is a failed query when it carries the
  ID of a query of the question that is open, and is ignored otherwise. A TCP reply that does not
  match the query, and a failed TCP retry after a truncated UDP answer, are failed queries.
- The address policy of section 8.3, step 4, is the implementation's reading of the IANA registries
  as updated 2025-10-09.
- The wait timeout counts from the first round of queries, after discovery; discovery has its own
  deadline. A wait made through `Within` has the deadline of the check over both (section 8.11).
- Refused as invalid input: jitter above 50 percent, an interval below 1 s, expected values that
  have no wire form for the question's type, pseudo-types and meta-types, more than `max_questions`
  questions in a call or more than `max_questions_per_round` in one round. Refused as configuration
  errors: zero timeouts, `max_servers` of zero, `max_questions` outside 1 to 256,
  `max_questions_per_round` below `max_questions` or above 8192, `max_cname_links` above 16,
  `servfail_retries` above 3, more than 16 resolvers, a resolver listed twice, recursive discovery
  without resolvers, an empty static list, a static list longer than `max_servers` or with an entry
  that is not asked, discovery from the root without a root hint, with more than 32 of them or with
  none in the configured address families, and a resolver, static name-server or root-hint address
  with port 0, the unspecified address or a multicast address (section 8.3).
- The values of an answer are deduplicated and sorted; a TTL with the high bit set is read as zero
  (RFC 2181 section 8); in `wait`, identical questions are asked once per round (`observe` asks each
  question it is given).

### 8.10 Tracing and testing

Events, target `zonewright::inspector`:

- `DEBUG`, one per question: server address, record type, recursion flag, answer kind and duration.
  No question name and no record value. A question of a discovery from the root that is answered
  with a referral has the kind `referral`; the same answer to any other question is
  `not_authoritative`, as before. A question that the deadline of a call left no time to send
  (section 8.11) emits nothing: nothing went out. A question that is dropped before it has an answer
  emits the event at the drop, with the kind `canceled` and the time up to the drop, from a guard
  the question holds while its exchange runs, as the operation event does for a dropped call
  (section 5.6). Such questions are the ones still under way when a CNAME lookup is decided (section
  8.7), which since the lookup asks every resolver at once is the usual case for the resolvers
  behind the two that decide, and the ones in flight when the application drops a call. The query
  may have reached the server, so its log has an entry the events would otherwise not explain. A
  question whose future is never polled has sent nothing and emits nothing.
- `WARN`, one per discovered name server that is not asked: the zone, the NS name, the address when
  there is one, and the reason.
- `WARN`, one per wait that succeeds with servers that are not asked left out (section 8.6): the
  zone, the numbers left out (`unaskable_ignored`, and `no_route_ignored` for servers no question
  could be sent to, section 8.4), the rounds and the elapsed time in milliseconds. A question that
  could not be sent has the kind `failed` in its query event, whatever `report_no_route` says.

NS names and their addresses are public delegation data, not secrets (hard rule 1 concerns secrets).
No event carries a value of a record the application asks about, and none carries a question name
other than the zone.

Testing without the network:

- The transport sits behind a private trait with one method (send this message to this address, get
  a message or a classified failure). Unit tests of discovery, classification, quorum and the wait
  loop use a table-driven implementation and tokio's paused clock, so a "five minute" wait runs
  instantly and deterministically.
- The sockets sit behind a second private trait (open a UDP socket, send and receive a datagram, one
  exchange over TCP). Unit tests of the transport's own rules (when the second datagram goes out,
  which answers count, which query goes to TCP) use a scripted server on the same paused clock, so
  "the answer to the first datagram arrives 500 ms after the second was sent" is exact.
- Integration tests use the mock crate's DNS server (section 12.1) on loopback over real UDP and
  TCP: truncation and TCP retry, `FORMERR` without EDNS, a dropped datagram and the second one,
  wrong-ID datagrams, silent servers, lame servers, lagging servers, CNAME answers. They reach it
  through `NsDiscovery::Static` and through `resolvers`, both of which accept loopback addresses
  because the application supplies them.

The same seam serves an application's test stand, where every question has to go to one stub server
and none may reach a real resolver or a root server. The configuration is: the stub as the only
entry of `resolvers`, `NsDiscovery::Static` with the stub as its only server, and
`accept_static_without_aa` when the stub never sets the AA flag. Then discovery asks nobody (the
static list is the answer, and its source is `NsSource::Static`), every round of `observe`,
`observe_at`, `wait` and `wait_at` asks the stub, and the CNAME lookup and `query_recursive` ask the
stub as the resolver. `discover_zone_of` and `resolve` ask the stub too: with a static list the
servers of the list say which zone a name belongs to (section 8.13), so the stub has to answer the
question `name SOA` the way a name server or a resolver does, with the zone's SOA record in the
answer or in the authority section of a negative answer; a stub that never sends a SOA record names
no zone, and those two calls fail with `NoNameServers`. The inspector has no other address to send
to: nothing is compiled in that it would fall back to, and the default resolvers are gone once
`resolvers` is replaced. For the calls that take a zone, two tests hold this, and
`with_a_stub_the_zone_of_a_name_and_a_chain_ask_only_the_stub` (`within.rs`) and
`one_stub_serves_the_zone_of_a_name_and_a_chain_across_zones` (`tests/inspector.rs`) hold it for
`discover_zone_of`, `resolve` and a wait under a deadline:
`with_a_stub_as_resolver_and_static_list_every_question_goes_to_the_stub` (`within.rs`) records
every exchange of the engine and finds no other address, and
`one_stub_serves_discovery_rounds_and_cname_following` (`tests/inspector.rs`) does the same calls
over real sockets and finds each question in the stub's log, once. This setup does not depend on
which discovery the application uses in production.

Discovery from the root has its own seam: the root hints are a setting (section 8.12), so a test
points them at a stub and the descent starts there instead of at the root servers. What a referral
names is asked on port 53 and goes through the address policy, as in production, so a stub on
loopback can stand in for the root and for every zone it answers for with authority, not for a chain
of delegations across several loopback servers; the unit tests of `iterative.rs` cover such chains
with the table-driven transport. `the_zone_of_a_name_from_a_stub_root_asks_the_stub`
(`tests/inspector.rs`) runs `discover_zone_of` that way and finds every question in the stub's log.
A stand that wants every question at one stub uses the static list above.

### 8.11 One source and one deadline for a check

Two additions for an application that checks a zone on behalf of a person and shows the result: it
has to say where the rows came from, read all rows of one check from the same place, and finish
within a budget. Asked for by an application on 2026-12-06.

**The source.** Every list of name servers has an `NsSource`: `Static` (the configured list),
`Recursive` (the resolvers named the servers) or `Iterative` (the delegations were followed from the
root). `Inspector::discover` returns the list and its source in one value, a `Discovery`, which also
holds the zone. `Report::source` repeats it for a wait. The source says who named the servers; the
rows themselves always come from the servers of the list, asked with recursion not desired.
`query_recursive` is the other source there is, the resolvers: its result pairs every answer with
the address of the resolver that gave it, and it has no `NsSource`.

**Pinning.** `observe_at` and `wait_at` take a `Discovery` instead of a zone. They discover nothing
and do not look at the cache: every round asks exactly the servers of that value. A check that reads
several record types in several calls therefore reads all of them from one list, also when the
cached list expires or the delegation changes between two calls; `observe` and `wait` with a zone
discover on their own, each time (from the cache while it is fresh). A `Discovery` has no public
constructor and its fields are private: the only lists an application makes up itself are static
ones, which keeps the rule that `accept_static_without_aa` reaches the configured static list and
nothing else. A name outside `Discovery::zone` is `InvalidInput`.

Rejected: a "session" object that owns the list and the questions (one more type that repeats every
method), and a source field on `NameServer` (the source belongs to the list, not to a server; a
static server has none to tell).

**The deadline.** `Inspector::within(budget)` returns a `Within`, a view of the inspector with one
deadline, `budget` after that call, for every call made through it: `discover` and `name_servers`,
`discover_zone_of`, `resolve`, `query_server`, `query_recursive`, `observe`, `observe_at`, `wait`,
`wait_at`, and the CNAME lookup (`Within` implements `CnameLookup`, so `follow_cname` over it shares
the deadline across the links of a chain). The deadline is passed down to the single place where a
question is sent (`Engine::ask_reply`) and to the bound of a discovery, so it holds for all of them
without a timer of its own around each call:

- A question is bounded by `query_timeout` and by the deadline, whichever is earlier. Without an
  answer by then it is `Answer::Timeout`. A question the deadline leaves no time for is not sent and
  is `Answer::Timeout` too. The rows that were answered in time stay in the result: a round cut by
  the deadline is a result with `Timeout` rows, not an error.
- A discovery is bounded by `discovery_timeout` and by the deadline. Cut by either it is
  `NoNameServers` with the cause `TimedOut`, the detail says which bound it was, and nothing is
  cached.
- A CNAME lookup that is not decided by the deadline is a `LookupError`: the resolvers without an
  answer gave no vote (section 8.7).

The limits of the configuration stay in force; the deadline only shortens. `Within::remaining` is
what tells a `Timeout` row that the deadline produced from a server that did not answer within
`query_timeout`: after the call it is zero in the first case. `Answer::Timeout` itself is not split
in two, because for every rule that reads it (section 8.6, the quorum of section 8.7) the two are
the same thing: no answer.

**A wait under the deadline.** The first form of `Within` left the wait out, because a wait has a
timeout of its own. An application that waits for a DNS-01 record inside a larger budget then had
two clocks and had to subtract by hand, with discovery outside both. `Within::wait` and
`Within::wait_at` give the wait the deadline as a second bound: the wait ends at the earlier of its
own `WaitOptions::timeout`, which still counts from the first round, and the deadline, which counts
from `Inspector::within` and so includes discovery and whatever the check did before. What the
deadline does, exactly:

- Discovery not finished by the deadline is `NoNameServers` with the cause `TimedOut`, as for every
  call; no round ran, so there is no report.
- A round is cut at the deadline like a round of `observe`. Its answers count: if those that arrived
  satisfy every expectation at every server, the wait succeeds. Otherwise the result is
  `Err(Timeout { report })` with `Report::deadline_reached` true; a question without an answer by
  the deadline is `Answer::Timeout` in that report, and so is one the deadline left no time to send.
- No round starts at the deadline or after it. When the pause before the next round would reach the
  deadline, the wait ends at once, with the report of the round it has and `deadline_reached` true:
  a round at the deadline could ask nothing and would replace real answers by `Timeout` rows, and
  sleeping to the deadline would spend the rest of the check's budget on nothing.
- At least one round runs, as always. With the budget already spent it sends nothing, every row is
  `Timeout` and `deadline_reached` is true.
- When the wait's own timeout comes first, everything is as in section 8.6 and `deadline_reached` is
  false. It is false in every report of a wait made without a deadline, and in a satisfied one.

`deadline_reached` is a field of `Report` rather than a new error variant: what ended the wait does
not change what the caller holds (the last round, per server), and `is_retryable` reads the report
the same way for both.

The public API stays with `std::time`: the budget is a `Duration`, and the instant it ends at is
private. Rejected: a deadline field in `InspectorConfig` (a budget belongs to a check, and one
inspector serves many checks at once); a parameter on every method (a breaking change to each of
them); leaving it to the application to wrap calls in a timeout of its own (it then loses the rows
that were answered, and has to share the remaining time between its calls by hand).

### 8.12 Discovery from the root

`NsDiscovery::Iterative(roots)` finds the name servers of a zone by following the delegations from
the root servers, asking no resolver. `NsDiscovery::from_root()` is that discovery with the
compiled-in root hints; an application that runs its own root, or a test, gives its own list. What
answers there is held to what a root server answers with authority (below, "What a root server
answers with authority"): a stub that answers every zone with authority itself is a static list, not
a root.

Root hints. `ROOT_SERVERS` holds the IPv4 and IPv6 addresses of the thirteen root servers on port
53, from the root hints file IANA publishes (<https://www.internic.net/domain/named.root>, last
update 2026-11-12, root zone version 2026111201, read on 2026-12-06). The list changes rarely (the
addresses of `b.root-servers.net` changed in 2023), and a descent needs one reachable root, so a
list that has fallen behind by one server still works; it is compared with the published file when a
release is prepared. The hints are the application's choice like `resolvers`: no address policy
applies to them, loopback and private addresses are accepted, and `Inspector::new` refuses with
`InspectorError::Config` an empty list, a list of more than 32, an address no query can be sent to
(section 8.3) and a list with no address in the configured `ip_families`. The descent does not ask
the root for a newer list (no priming query): the hints are used as given.

For a zone, in place of steps 1 and 3 of section 8.3:

1. The NS names. Ask for `zone NS` with recursion not desired, starting at the root servers. Each
   answer is read as from a name server (section 8.4), and one of three things follows:
   - An answer with the AA flag ends the walk: the NS records owned by the zone are its NS names. An
     authoritative NXDOMAIN, an authoritative answer without NS records, or a CNAME, means that the
     name is not a delegated zone: `NoNameServers` with the cause `NotDelegated`. From a server of
     the root only an answer a root server gives counts as authoritative (below, "What a root server
     answers with authority"); any other is read as an answer that is not a referral.
   - A referral moves the walk one zone cut down: an answer without AA whose answer section is empty
     and whose authority section holds NS records and no SOA. An answer without AA that holds the NS
     records in the answer section is not a referral and is not followed: a resolver that intercepts
     the root's addresses answers in that shape. The walk moves on to the next server of the cut.
     The NS records must have one owner, and that owner must be strictly below the cut whose server
     answered and at or above the asked name. A referral upward, sideways or to the same cut is not
     followed, so a walk has at most as many steps as the name has labels and cannot loop.
   - Anything else (no answer, a refusal, a failure, an answer without AA that is not such a
     referral) moves on to the next server of the same cut. When no server of a cut is left, the
     walk has failed; at the root the cause is `RootUnreachable`. At the root the walk also stops
     once two root servers have left the question without an answer, and does not wait for the
     others (below, "A root that cannot be reached").

   The zone's own NS set, given with authority by one of its servers, is what counts: it is what a
   resolver ends up with, and it is what `Recursive` discovery returns. When the zone is delegated
   and none of the delegated servers gives that answer (all of them silent, lame or refusing), the
   NS names of the delegation are used instead. The discovery then succeeds with servers that do not
   answer for the zone, each of them a row that says so, where an error would have hidden the very
   thing a person checking a zone needs to see: a domain pointed at a provider where the zone was
   never created is the usual case. Such a list is returned and not cached (step 7 of section 8.3
   caches a list only when the zone's own NS set was read), so the next call looks again; and it is
   not taken at all when the walk ended because the deadline of the call passed or the question
   limit was reached, since the servers of the zone were then not all asked.

   Such a list says what it is: `Discovery::from_delegation` is true for it and false for every
   other list, and `Report::from_delegation` repeats it for a wait. The list is the parent's
   statement, which the zone has not confirmed and which can differ from the zone's own NS set; a
   wait over it keeps it for its whole duration (section 8.6) and can therefore be satisfied without
   the zone's own NS set ever having been read. An application that requires the zone's own answer
   reads the flag and treats such a list as not established. And the list is whole or it is an
   error. On the way down a referral is read leniently (an NS value that cannot be read is skipped,
   at most 16 names and 8 glue addresses per name and family are kept), because there a skipped
   server is one server less to ask. As the result that would be a silently shortened list, so the
   cut remembers what was left out and the delegation is then not taken: an unreadable NS value is
   `NoNameServers`, more than 16 NS names or more than 8 glue addresses of one name and family is
   `TooManyNameServers`, as for the zone's own NS set (section 8.3, steps 2 and 3).

2. The servers of a cut. A referral names them; glue from its additional section is used only for a
   name at or below the cut whose server gave the referral (that server has no say about names
   elsewhere), only in the configured address families, and only where the address policy of section
   8.3, step 4, accepts the address. A referral can therefore not send a question to a host inside
   the process's own network. At most 16 NS names and 8 addresses per name are read from one
   referral. The addresses of a cut are asked one at a time, starting at a random one so that the
   first server of a list does not take every first question; servers that came without usable glue
   are asked after them, each once its address has been looked up as in step 3. Such a lookup can
   meet a server without glue itself; this nests two deep and no further, and a name whose lookup is
   under way is not looked up again inside it, which ends the mutual case (the servers of zone A
   named under zone B and the reverse). A lookup the nesting stops is put off, not given up: the
   outermost walk looks it up from its own level once it has no other server of the cut to ask, and
   then tries the servers that waited for it again ("The nesting limit does not depend on what is
   remembered", below).

3. The addresses. For each NS name and each configured address family, ask for the address record
   the same way, from the deepest cut already known for that name down to an authoritative answer.
   The answer that there is none (NODATA, NXDOMAIN) is an answer, as in section 8.3; a walk that
   fails is not, and the discovery fails with `NoNameServers` naming the NS name. A CNAME is
   followed, at most 8 links, loops rejected. Glue is not the final address of a name server: it
   only shows the way down. There is one exception, and it belongs to the case of step 1 in which
   the NS names are the delegation's because no server of the zone answers for it. A name server
   inside that zone then has nobody to give its address with authority either, so the glue of the
   delegation, as the parent's servers gave it, is its address; the address policy of section 8.3
   applies to it like to any other, and a refused one is a row that is not asked. A name server the
   delegation has no glue for fails the discovery as before. More than 8 addresses for a name and
   family, or more than 16 NS names, is `TooManyNameServers`, as in section 8.3.

Steps 2 and 4 to 7 of section 8.3 then apply unchanged: the address policy, one `NameServer` per
address on port 53 with the servers that cannot be asked kept as rows, `max_servers`,
`discovery_timeout` over the whole, and the cache. The servers found always need the AA flag.

What is kept during one discovery, and dropped with it: the servers of every cut seen and every
address established. The walk for the address of `ns1.example.net` after the walk for `example.org`
starts at the root; the walk for `ns2.example.net` after that starts at the servers of
`example.net`. The addresses stay with the discovery. The cuts are also remembered by the inspector
for later discoveries, as the next part says.

Delegations remembered between discoveries. Asked for on 2026-12-07 by an application, after the
review of 0.4.0, for 0.4.1; revised after four reviews and a design of the trust rule (findings F1
to F9, N1 to N8, M1, V1 and V3, and X1 to X13 of that design, below). Before, only the finished list
of a zone was cached, and every discovery walked down from the root again. Twenty names through
`discover_zone_of`, one root hint, defaults, cold (without the memory) and warm
(`twenty_names_in_the_four_shapes_ask_what_the_design_measured` in `iterative.rs`):

| Shape                                                                         | Cold | Warm |
| ----------------------------------------------------------------------------- | ---- | ---- |
| `example.org` under `org`, its servers in the zone with glue                  | 63   | 44   |
| names under `sub.example.org`, delegated with glue by the servers above       | 82   | 44   |
| `example.org` served by `ns1.provider.net`, without glue, under `net`         | 121  | 83   |
| names under `sub.example.org`, delegated with glue by the server of the third | 142  | 104  |

In the first shape the servers of `org` are asked once instead of twenty times; the root is asked
twenty times in both. The design, by the lead agent (decision 135):

- What is remembered. A cut below a top-level domain, for the inspector as a whole (every call and
  every `Within` of it), as a referral the walk followed gave it: its NS names, its glue in the
  configured address families before the address policy, and what was left out when the referral was
  read (step 1). The walk follows a referral only from a server of a cut it already holds, only
  toward the asked name and only to a cut strictly below the one whose server gave it; so a cut is
  remembered only when it was reached through a chain that started at the root hints and that the
  rules of this section accepted, and only when that chain is glue alone (below). Not remembered:
  the root (it is the hints); the top-level domains, which every discovery takes from its own root
  answer; a cut of several labels that a root referral names, which real root servers do not send
  (they delegate top-level domains only), and every cut below one: the walk follows such a referral
  within its discovery, as before, and keeps nothing of it (F5); an answer without AA that is no
  referral, an authoritative answer the root rule does not take, the addresses established, the
  zone's own NS set (that is the list of the cache, step 7 of section 8.3), and any failure. The
  note of `root_unreachable_ttl` stays the one failure the inspector remembers.
- Which remembered cut is trusted: the glue-chain rule. A cut is remembered only when the chain of
  referrals that produced it consists of glue alone: from a server of its top-level domain down to
  the server that referred to the cut, every server was asked at an address that the referral of its
  own cut gave as glue, none at an address the walk had to look up and none at a root hint address.
  The cut keeps the address of the top-level server that chain began at, its source. A discovery
  uses a remembered cut only after its own root referral for the cut's top-level domain gives that
  address as glue. Nothing else of the two root referrals is compared: not the name sets, not the NS
  name the address was glue of, not the order, not the glue of other servers. A walk for a name
  under a top-level domain the discovery has not been given yet asks the root (the first question of
  that walk without the memory too).

  Why it holds against an interceptor at the configured root hint addresses. Let a clean discovery D
  (none of its questions went to an address captured when it was sent) be given a cut C, stored by a
  discovery D' from the chain h0 to hm: h0 a server of the top-level domain t asked at address a0,
  each later hi asked at glue that the referral from the one before gave for its cut, hm the server
  that referred to C, none at a root hint address. An interceptor that holds the root hint addresses
  only cannot answer for any host on that chain, so every referral on it is what the host at its
  address said. D's root is not captured and gives a0 as glue for t, so a0 is a server of t, and by
  induction along the chain C is a delegation the DNS had when D' asked, at most 30 s ago. The only
  fact from a root address in the chain is "a0 serves t", and D's own root confirms it.

  Why the rule before it was replaced. That rule kept, per cut, the server of the top-level domain
  its chain began at and admitted the cut when the root of now gave that server at that address; but
  a cut learned from a server whose address the walk had looked up inherited that source while
  resting also on the root answers and servers of the lookup, which nothing checked again. A design
  of the trust rule after the fourth review found three ways through it, each confirmed by a test
  (now `a_cut_below_a_looked_up_server_is_not_remembered_across_top_level_domains`,
  `..._within_one_top_level_domain`, and
  `a_root_that_answers_one_top_level_domain_unlike_a_root_is_detected_with_the_memory_as_without`),
  and a fourth by trace (`a_chain_through_a_root_hint_address_is_not_remembered`). The first: while
  the root's address is intercepted, `example.org` is learned from the real `org` server, and
  `sub.example.org` from a server of `example.org` whose name, without glue, was resolved through
  the interceptor's `net`; after the interception the real root confirms the `org` server, and
  `sub.example.org` pointed at the interceptor's server, where a discovery without the memory finds
  the real one. The second is the same inside one top-level domain, through the rotation of its
  servers; the third lets a later discovery skip the walk that would have asked the root about
  another top-level domain and so miss an answer unlike a root's; the fourth is a top-level server
  at a root hint address. The rules before that one compared the stored and the current top-level
  delegation as a whole, and an interceptor that left glue out (M1), or copied one server's real
  glue and left out or faked another's (V1, V3), planted cuts used after the real root was back.

  What this resists and what it does not:

  | Who                                                                                                                                         | After it is gone                                                                                                                                                                                                                                                              |
  | ------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | An interceptor at the configured root hint addresses only                                                                                   | Nothing it said is used through the memory; lists cached while it was there are kept for `ns_cache_ttl`, as in 0.4.0                                                                                                                                                          |
  | One that also answers at addresses of top-level or zone servers (a network that intercepts all DNS and answers the root plausibly included) | A cut it gave is used for at most 30 s; a list found through that cut lives in the list cache as in 0.4.0, no longer than `ns_cache_ttl` from when the oldest cut behind it was learned; so what it said is bounded by `ns_cache_ttl` after it said it, as without the memory |
  | A spoofed referral the transport accepted                                                                                                   | As the line above                                                                                                                                                                                                                                                             |
  | A hostile server of a zone                                                                                                                  | Speaks for its zone, as in DNS; its referral is kept where a walk without the memory might have asked another server of the zone                                                                                                                                              |

  The configured root hint addresses are those an interceptor must hold for the first line: a root
  server that is not among the hints (the IPv6 addresses of the root when only IPv4 hints are
  configured, say) is to the walk a server below the root, and one that answers there is in the
  second line. The difference from 0.4.0 in the second line: such a server reaches lists of zones
  that a discovery without the memory would not have asked it about, those discovered through a cut
  it gave within the cut's 30 s
  (`a_list_found_through_a_planted_cut_is_served_no_longer_than_ns_cache_ttl` in `harness.rs`: a
  list found at 10 s through a cut planted at 0 s is still served at 299 s, not at 300 s); the bound
  in time is the one 0.4.0 has for the lists of the zones it was asked about.

  No rule that skips a question resists the second and third lines: every remembered cut was said by
  some server below the root, and such an interceptor can answer in that server's place; asking the
  server again is the question the memory exists to save. 0.4.0's list cache already returns an
  undetected interceptor's list of the zones it was asked about for `ns_cache_ttl` without asking
  the root; the memory does not change that. The cost of the rule: a cut below a name server whose
  address had to be looked up is not remembered, so the fourth shape above asks 104 questions where
  the rule before asked 47, by using exactly the cut it could not vouch for.

- A discovery that meets an answer unlike a root's leaves nothing. When any root address answers a
  question of a discovery with a message the root rule does not take (the messages that set
  `answered_unlike_a_root`), the discovery discards the referrals it has yet to publish and removes
  remembered cuts below the top-level domains its root gave it. For the rest of the walk it learns
  and recalls no shared cuts (F4, N7). The invalidation also prevents other discoveries from
  publishing referrals learned before it. This is not needed for the argument above; it narrows what
  a detected interceptor that also answers plausibly elsewhere leaves behind. Silence at the root
  does not count: it says nothing about who answers there. What can remain: a discovery running at
  the same moment that already took such a cut keeps using it until it ends, and may cache a list
  found through it, stamped with the cut's basis. One such answer empties the memory under the
  top-level domains of that discovery for every discovery, so a network that answers unlike a root
  again and again keeps it empty there: each discovery then costs what it costs without the memory,
  and its result is the same. A flaky network loses the saving, never correctness.
- How long. A remembered cut is used while it is younger than 30 s, than the smallest TTL of the
  records of its referral (the NS records of the authority section and the address records of the
  additional section) and than `ns_cache_ttl`, all counted from the arrival of the referral, and
  only while its basis is younger than 30 s and than `ns_cache_ttl`. The basis is the oldest arrival
  of anything the cut rests on: the referral of the cut whose server gave it, with that cut's own
  basis, and, when the address of that server was looked up (a server without glue), the oldest
  remembered cut the discovery used, since the lookup may have gone through one (F1: before this, a
  cut learned from a server whose address came through a remembered cut of another zone was as young
  as its parent, and a delegation changed at its parent could be followed for one more life per such
  lookup, chained). Taking the oldest cut of the whole discovery for a lookup is coarser than needed
  and only shortens lifetimes. Using a cut renews nothing. A newer referral for the same cut, which
  a discovery receives only when it has to ask the parent, replaces it, since it is what the parent
  says now. A TTL of zero is not remembered; with `ns_cache_ttl` zero nothing is, as nothing is
  cached.
- The life of a cut: 30 s, a constant. The maintainer's decision of 2026-12-08: a cut is used for at
  most a fixed time, independent of `ns_cache_ttl`, because that bounds how long a cut a server
  answering at the addresses of top-level or zone servers gave, or a changed delegation whose old
  servers still answer, steers walks, while a burst of checks keeps the saving; the value, 30 or 60
  s, to be chosen by measurement. Questions without the memory and with it, default configuration
  (`ns_cache_ttl` 300 s), the clock paused (`the_life_of_a_cut_is_set_by_what_it_saves`):

  | Load (5 minutes unless said)                      | Without        | 30 s     | 60 s     |
  | ------------------------------------------------- | -------------- | -------- | -------- |
  | 20 names of one zone at once                      | 63             | 44       | 44       |
  | `wait` on the zone, every 5 s (the default pause) | 127            | 127      | 127      |
  | `wait` every 10, 15, 30, 60 s                     | 67, 47, 27, 17 | the same | the same |
  | `discover_zone_of` of one name, every 5 to 60 s   | 12             | 12       | 12       |
  | a new name of the zone, every 5 s                 | 189            | 139      | 134      |
  | a new name of the zone, every 10 s                | 99             | 79       | 74       |
  | a new name of the zone, every 15 s                | 69             | 59       | 54       |
  | a new name of the zone, every 30 s                | 39             | 39       | 34       |
  | a new name of the zone, every 60 s                | 24             | 24       | 24       |
  | 5 names of one zone, once a minute for 10 minutes | 54             | 42       | 42       |

  The crate's wait discovers the servers once and then asks only them, so the memory saves nothing
  in it whatever its life; polling the zone of one name is served by the list cache; checks repeated
  once a minute save only within each burst, the same under both values. 60 s saves more only when
  an application asks a new name of one zone every few seconds, 5 questions in 5 minutes against
  about 140, and pays for it with twice the window in which an interceptor's answers at top-level or
  zone addresses, or a changed delegation whose old servers still answer, steer walks. So 30 s.

  The life of a cut does not bound results. A list found through a cut lives in the list cache as in
  0.4.0, no longer than `ns_cache_ttl` from when the oldest cut behind it was learned; so what a
  server answering at top-level or zone addresses said is bounded by `ns_cache_ttl` after it said
  it, as without the memory. The maintainer's decision of 2026-12-08, after the fifth review: the
  code is not changed and this is what is claimed. Rejected: capping such lists at the rest of the
  cut's 30 s. A trial of it by the reviewer made lists and zones of names found through a cut expire
  within 30 s while a discovery without the memory keeps them for `ns_cache_ttl`, so five names of
  one zone checked once a minute for 10 minutes cost 90 questions with the memory against 54 without
  (42 with the memory as it is): more than no memory at all.

- The bound on a changed delegation. A remembered cut that rests on a referral received before a
  delegation changed at its parent is not used once 30 s (or `ns_cache_ttl`, when shorter) have
  passed since the change. A list built by a discovery that used remembered cuts is stamped in the
  cache with the basis of the oldest of them when that is earlier than the time of storing, and so
  is the zone found for a name, and is kept as any list, for `ns_cache_ttl` from that stamp: once
  `ns_cache_ttl` has passed since a delegation changed at its parent, no cached list or cached zone
  of a name that rests on a referral received before the change is used, apart from a list or zone
  stored by a discovery that was running at the moment of the change, which is stamped when it ends,
  as before the memory. That is the bound the list cache gave alone. What changes is where it
  applies: before, a zone whose list was not cached was always walked from the root; now a discovery
  of any zone below a remembered cut can follow a delegation of that cut that changed less than 30 s
  ago, where a discovery without the memory would ask the parent and follow the new one.
- A cut whose servers do not help is forgotten and learned again. When a walk ends at a remembered
  cut without a referral or an authoritative answer, and a server of the cut was tried, the cut is
  dropped from the memory (only the stored referral the discovery took, identified by a number given
  when it was stored, not a newer one another discovery stored meanwhile, F9), and the walk goes to
  the parent to learn the delegation again (N3). A server was tried when a question went to it, or
  when the lookup of its address completed without the nesting limit or the guard against a lookup
  inside itself firing during it: it found no address, or failed for reasons of its servers. That
  covers silent, lame and refusing servers, and server names that no longer have an address (X5:
  before, a zone that moved and whose old host names were deleted was returned with its old
  delegation for the life of the cut). When the parent gives another delegation (the zone moved),
  the walk follows it in the same discovery; when it gives the same one, the walk fails as it did,
  without asking the same servers the same question a second time, and the result is the one without
  the memory; when the parent gives none, the walk also fails as it did at the cut. Not forgotten
  for what is this call's context: the deadline of the call passed, the question budget ran out, or
  a server waited for a lookup the nesting limit put off (F8). This remembers no failure: it stops
  nothing, it only takes away a success that did not help.
- The address policy applies when a cut is used. The servers of a remembered cut are worked out from
  its names and glue each time it is taken from the memory, by the same function that works them out
  from a referral just read, with the address policy and the address families in force. In one
  inspector these cannot change (the configuration is fixed at `Inspector::new`, and `within`
  changes only the deadline), so the servers are the same; the point is that no address is asked
  because it was accepted once, and that the stored glue keeps the addresses the policy refuses, so
  that the detail of a cut whose addresses are all refused says why, as without the memory.
- The root is asked by every discovery. The first question of every discovery goes to the root hints
  and is chosen and judged as without the memory: the memory is read only below a top-level domain
  the root has delegated in this discovery. So when a discovery without the memory fails at its
  first question, the one with it fails the same way, with the same note of `root_unreachable_ttl`
  and its clearing. Later in a discovery, while the delegations do not change, the memory never adds
  a question to the root, and it skips one only where a remembered cut lets the walk skip a cut
  every server at glue of which would have failed, so that a walk without the memory would have
  fallen back to a name it had to look up under another top-level domain. Then, when a root address
  answers some top-level domains like a root and others unlike one, the discovery with the memory
  does not see that answer, as it does not see any other answer of a server it does not ask. Apart
  from that, `RootUnreachable` and `answered_unlike_a_root` come out as without the memory (I2 of
  the design). Rejected: trusting a remembered cut for its lifetime without asking the root. The
  root's answer is the one check that a network answers DNS itself, and it is made per discovery. A
  process that moves to such a network (a laptop on another network, a resolver with local zones
  that answers at every address) would for the life of a cut have that network's answers at the
  remembered addresses of the top-level and zone servers taken as authoritative: with local data, a
  success that a walk from the root refuses; without AA, the cause `Other` in place of
  `RootUnreachable`, which an application that falls back to resolvers on `RootUnreachable` does not
  recognize. The price of asking the root is one question per discovery: 44 questions for the twenty
  names of the first shape, where trusting the memory would ask 25. Rejected too: asking the root
  once per period, which leaves the same window.
- The nesting limit does not depend on what is remembered (F2, N1, N2). An address lookup for a
  server without glue may meet another one, two deep (step 2). A remembered cut can spare a lookup
  one level of that nesting, so with the limit as it was, a first discovery could give up on an
  address where a later one, starting below a remembered cut, found it. Now a lookup the limit stops
  is put off instead of given up. When the outermost walk then finds no server of a cut it could
  ask, it looks up the names put off from its own level, the deepest first: a name whose own lookup
  puts off another name is taken up again after that one, and only after a name that had not come up
  before, so a round ends. Then it tries the servers that waited for them again, and repeats for as
  long as a round establishes a new address; a round that establishes none ends the walk, as does
  the question limit (each such round costs a question) and a bound of 160 rounds. Addresses already
  established in the discovery are taken at any depth. Names put off belong to the outermost walk
  that put them off and are dropped when the next one starts (N8). A lookup that failed for reasons
  of its servers (no lookup inside it was put off or stopped by the guard against a lookup inside
  itself, and the deadline had not passed) is not made again in the discovery, so silent servers
  cost their timeouts once (N2). Measured with a chain of n zones without glue, each served by a
  server of the next, the last with glue
  (`chains_of_one_to_seven_lookups_without_glue_reach_the_zones_own_ns_set`,
  `silent_servers_at_the_end_of_a_chain_are_asked_once`,
  `a_cycle_of_lookups_without_glue_ends_with_the_error_of_0_4_0`; the same scenarios run on 0.4.0
  for the comparison): 0.4.0 returned the zone's own NS set for one and two lookups, the
  delegation's list without having asked the zone's server for three, and the error "the A address
  of name server ... could not be established" from four on; now every length up to seven (the
  longest tried) gives the zone's own NS set, 4 + 2n questions, cold and with remembered cuts. With
  the last zone's server silent, every length ends with the error 0.4.0 gave ("the A address of name
  server ... could not be established from the root"), and each silent server is asked once, one
  query timeout each (3 s with one silent server in the tests). 0.4.0, with the same scenarios, took
  6 s for one and two lookups (it asked the silent server twice; with two silent servers, as the
  critic measured, that ran into `discovery_timeout` and ended in `TimedOut`), 3 s for three, and 0
  s from four on, where it gave up before it reached the server. A cycle of zones naming each
  other's servers without glue ends with the error of 0.4.0, at once. The price: a zone whose server
  lies at the end of a long chain without glue, hostile or not, can make a discovery spend its whole
  budget, 160 questions within `discovery_timeout` (a chain of 80 lookups ends there with "the
  discovery needs more than 160 questions"); 0.4.0 gave up at the nesting limit after about a dozen.
  The bound per discovery is the one that always held, and a zone could already reach it by fanning
  out.
- How much. At most 512 remembered cuts. Storing into a full table drops its expired cuts first and
  then the cut that expires first, unless the new cut expires sooner than every cut stored: then it
  is not stored (F7). The top-level domains are not remembered at all. A zone can create cuts only
  below itself, one per referral the walk follows, at most 160 in a discovery; such a flood pushes
  out other cuts, which costs later discoveries their questions and changes no result. A cut is
  typically a few hundred octets; the largest one a referral can make (16 NS names of 255 octets and
  8 addresses per name and family, the glue stored by the place of its name) is about 16 KiB, so the
  memory is bounded near 8 MiB, and is a few hundred KiB with real roots. Taking a cut from the
  memory takes one lock for one pass up the labels of a name. The questions of a discovery stay at
  most 160 and its time at most `discovery_timeout`; in an unchanged DNS the memory never adds a
  question (a cut forgotten for failing servers costs the question to the parent that a walk without
  the memory asks too); in a changed DNS, learning a delegation again costs the old servers'
  timeouts once.
- Concurrency. Discoveries that run at the same moment read and store cuts through one lock that is
  held only while the table is read or changed, never across a question. Two discoveries that learn
  the same cut store it twice; the later referral stays.
- Results. While the delegations do not change, the result of a discovery, its list, its error and
  every flag of either, is the one it gives without the memory, unless without the memory it would
  run out of its 160 questions or of `discovery_timeout`; only the questions differ
  (`remembered_cuts_change_no_result` runs fifteen scenarios of this section both ways). The bounds
  of a discovery are unchanged and per discovery.
- How it is checked. Besides one test per finding, a harness in `harness.rs` runs an engine with the
  memory against one without it over generated worlds and adversary schedules, and checks the
  invariants of the design after every discovery. A world is answered from zone data: zones under
  `org`, `net` and `com` with glue in the zone, served by a provider's host without glue under
  another or the same top-level domain, through a CNAME at the NS name, through chains of one to
  seven zones without glue, or through a cycle; sub-zones with and without glue; one or two root
  hints, sometimes a top-level server at a root hint address. A schedule of 8 to 20 steps advances
  the clock, may change a delegation (the old servers keep answering, or go silent with their host
  names deleted), and may let an adversary hold addresses: the root's (a per top-level domain choice
  of fake glue, names without glue through a fake top-level domain, some real and some fake glue, a
  referral below a top-level domain, an answer unlike a root's, silence, or answering as a top-level
  server at a root hint address; with the real root's answers losing their glue now and then), every
  address, or some addresses below the root; or the network loses questions and glue, or some
  servers never answer. After every discovery: a clean discovery under an interceptor at the root
  equals the one without the memory, and every cut the memory gave it is a delegation the world had
  in the last 30 s; the first question is the same, a failure at it is the same, and the memory asks
  the root about no top-level domain more; a discovery at least 30 s after any adversary is gone
  equals the one without the memory; during a capture of the root both report the same
  `RootUnreachable` and `answered_unlike_a_root`, unless the one with the memory asked its first
  question and left out a root question about a top-level domain the interceptor answers unlike a
  root or not at all (a mutation that hides an unlike answer from the engine with the memory fails
  this check, as does one that reads the memory before the root); in an unchanged world the results
  are equal, the memory asks no more questions when every server answers, every zone whose servers
  can be found gets its own NS set, and no silent server is asked the same question twice; a
  remembered delegation whose servers do not help is learned again; the memory holds no top-level
  domain, nothing a root referral named, and at most 512 cuts. The list cache is emptied before
  every discovery, except in one schedule in three, which keeps it in both engines: there the bounds
  above are counted in `ns_cache_ttl` instead of 30 s, the result-level bound of the memory, and the
  list of a zone found through remembered cuts must be stamped no later than the oldest of them (a
  mutation that stamps it with the time of storing fails this check). The default run takes 500
  schedules, each under two rotations of the servers' order (1000 runs, 332 of them keeping the list
  cache), and a variant runs three discoveries of a step at once under every kind of schedule,
  adversaries included (250 schedules): a batch under an interceptor at the root none of whose
  questions went to a captured address gets honest cuts only, and after the bound its results are
  the ones without the memory; the variable `ZONEWRIGHT_HARNESS_SEEDS` sets another number. Each
  earlier rule, put back as a mutation in a copy of the code, makes the default run fail, by the
  properties named: top-level domains remembered and taken without the root's glue (a cut that is
  not an honest delegation, the memory holding a top-level domain, a difference after the adversary
  was gone, more root questions); cuts a root referral named remembered (the memory holding them); a
  cut taken when the root gave no glue for its top-level domain (M1: a cut that is not honest, a
  difference after the adversary); a cut taken whenever the root gave any glue (V1, V3: a cut that
  is not honest); the rule of the fourth review, a chain through a looked-up server keeping its
  source (more root questions); a chain through a root hint address (X3: a cut that is not honest);
  the memory read before the root is asked (a different first question, and four more); a cut kept
  when its servers' names have no address (X5: not learned again); the nesting limit without the
  outermost walk's rounds (N1: a zone without its own NS set); failed lookups repeated (N2: a silent
  server asked twice).
- Configuration. None: the memory is on whenever the list cache is (`ns_cache_ttl` above zero), and
  `ns_cache_ttl` zero turns both off. A setting of its own was not added: it would change only the
  number of questions, and the life of a cut is the maintainer's bound (above).

Bounds: a question is bounded by `query_timeout` and the deadline of the call, a discovery by
`discovery_timeout`, and the number of questions of one discovery by 160. A zone under a top-level
domain whose two name servers are under another one takes seven (below), fewer when the cuts on the
way are remembered. The questions go out one at a time: the walk is a chain in which each step
depends on the last, and the address lookups reuse what the walks before them learned.

Observed on 2026-12-06, from a development machine against the root servers, with a program outside
the repository that calls `Inspector::discover` with `NsDiscovery::from_root()` and the default
`ip_families`: `example.org` (two name servers under `com`, no glue) took 7 questions and 0.5 s (the
root and the servers of `org` for the delegation, the root, the servers of `com` and one name server
of the name servers' own zone for the first address, then the zone's NS set and the second address);
`org`, `iana.org`, `ya.ru` and `8.8.8.in-addr.arpa` were found in 0.2 to 1.3 s each; a name inside a
zone (`www.example.org`) and a name that does not exist under `example` ended in `NotDelegated` on
an authoritative NODATA and NXDOMAIN. The six discoveries together asked 44 questions, 20 of them
answered with referrals. The repository's tests do not ask the root servers.

Transport: the questions are ordinary questions of section 8.4, so a truncated referral is asked
again over TCP and a `FORMERR` to EDNS without it. The events are those of section 8.10. There is no
query name minimization (RFC 9156): the root and the top-level domain's servers see the full name
asked, as they do from most resolvers. DNSSEC is not validated here either.

IPv6: `ip_families` decides which root hints are asked, which glue is used and which address records
are looked up, as it decides which addresses are looked up through resolvers. With `V4`, the
default, no question leaves over IPv6.

What the crate does not do when the root cannot be reached: fall back to the resolvers. The
application decides, and the error gives it what it needs: the cause `RootUnreachable` says that no
root server gave a usable answer (none answered, or what answered was not a root server, which is
what a network that intercepts port 53 looks like), and `query_recursive` on the same inspector asks
the configured resolvers, which iterative discovery does not use and so are free to be the fallback.
The cause is that of the walk that failed: also a walk for the address of a name server that got no
usable answer from the root has it, so it does not say that every root server is silent, only that
the root did not help where it was needed. The reasons: the two sources are different things to the
person reading the result (the zone's own servers against one resolver's view), and an application
that shows the source and reads a whole check from one source (section 8.11) has to make that switch
itself to be able to say that it made it; a fallback inside `discover` would return a list found
another way than the configuration says, under the same call; and the default resolvers are public
ones, which an application that chose the root precisely to depend on no third party would then be
sending its zone names to without having asked for it. An application that wants "the root, else
resolvers" for the list of servers itself keeps a second `Inspector` with `NsDiscovery::Recursive`,
which costs nothing until it is used (no socket is opened at construction), and calls it when the
first one fails with `RootUnreachable`.

What a root server answers with authority. A network that redirects port 53 to a resolver of its own
answers at the addresses of the root servers. When that resolver also serves local data (unbound
`local-data`, a split-horizon zone), it answers questions about those names with the AA flag. The
walk took any authoritative answer as the end of the walk at any cut, the root included, so
`discover`, `discover_zone_of` and `resolve` returned the local data with `NsSource::Iterative` and
no `RootUnreachable`: the opposite of what this section promises. Found by an application's review
of the release on 2026-12-07; the interception test covered only answers without AA.

A root server is authoritative for the root zone and for the zones it serves beside it. The root
zone holds the root's own records and, per top-level domain, its delegation: the NS set, which a
root server gives as a referral without AA, and the DS set, which it gives with authority. So from a
server of the root an authoritative answer (records, a CNAME, NODATA, NXDOMAIN) is taken only when

- the asked name is the root or a top-level name (one label), whatever the answer: the root zone's
  own data, or the data of a top-level zone the root servers serve themselves (`arpa` has been one);
- the asked name is at or below `root-servers.net`, whatever the answer: the zone that holds the
  names of the root servers, `a.root-servers.net` to `m.root-servers.net` as the root hints file
  names them, is served by the root servers, and the walk needs the addresses in it to discover the
  root zone itself (`discover` of `.`, and `discover_zone_of` for a name under a top-level domain
  that does not exist);
- or the answer is NXDOMAIN whose authority section holds the SOA of the root and no other: the root
  zone says that the name's top-level domain does not exist, which holds for every name below it
  (RFC 2308 section 3: the negative answer of an authoritative server carries the SOA of its zone).

Any other authoritative answer from a server of the root (records, a CNAME or NODATA about a name
below a top-level domain, an NXDOMAIN with the SOA of another zone or without one) is not a root
server's. It is read like an answer without AA that is not a referral: nothing to go on, the next
root hint is asked, and when no root hint gives a usable answer the walk fails with
`RootUnreachable`, which is noted for `root_unreachable_ttl` like any other failure at the root. The
detail names the kind `authoritative_below_a_top_level_domain` and says that something other than a
root server answers at the root's addresses; it quotes no record. Like the other answers that cost
no time it does not count toward the two silent root servers below: a network that intercepts DNS
answers every hint at once, and a hint it does not intercept may still be reached.

The cost of the rule, and what is not covered. Taken on purpose: a one-label name is answered with
authority by an intercepting resolver too, and is taken (`discover` of a local top-level zone such
as `lan` can read that zone's NS set from it; the addresses of its name servers, below the top-level
name, are then not taken, so the discovery still fails at the root, unless those names are
themselves of one label). Not established offline: whether the root servers still serve `arpa` (RFC
9120 sets out to separate its service from the root's; whether that is complete was not checked).
Where they do, a name of more than one label directly in the `arpa` zone is answered with authority
and passed over, so discovering the `arpa` zone itself can fail at the root; names below its
delegations (`in-addr.arpa`, `ip6.arpa`, and every reverse zone under them) get referrals and are
not affected. The rule is not widened for `arpa`: a resolver that serves the reverse zones of
private ranges as local zones, which unbound does by default, would be taken for the root. A stub
configured as the root hint that answers every zone with authority itself, as the repository's own
tests used before, now fails the same way: such a stub is a `NsDiscovery::Static` list (section
8.3), and a stub root serves what a root serves (the tests of the repository do that).

Below the root there is no such rule, and none is needed for the walk to hold together. A server is
asked only about names at or below the cut whose servers it was named among: a walk starts at the
deepest cut known that holds the name, and a referral is followed only to a cut strictly below the
last one and at or above the name. That is the general form of "a server of zone Z does not speak
for names outside Z", and it holds by construction. Within its cut a server may answer with
authority for any name: a server that serves a parent and a child answers for the child without a
referral (section 8.13), and which other zones a provider's servers hold is not known in advance.
Only the root's content is fixed and public.

A root that cannot be reached. Two things were added for an application that falls back to resolvers
when the root gives nothing (asked for on 2026-12-06, with sections 8.13 and 8.14).

First, the walk gives up at the root after two root servers that do not answer. Before, it asked
every root hint in turn; with thirteen hints behind a firewall that drops DNS that is thirteen query
timeouts, 39 s with the defaults, so the discovery timeout of 10 s always came first and the cause
was `TimedOut`: the one case the cause `RootUnreachable` exists for never produced it. With two, a
silent root costs two query timeouts (6 s with the defaults, inside the discovery timeout and inside
a budget of 8 s), and the error says what is wrong. Only a server that does not answer in time
counts toward the two: one that answers something unusable (a refusal, a failure, a network error,
an answer that is no referral) costs no time, and the walk goes on to the next, so a host whose IPv6
does not work but which was configured with `IpFamilies::Both` still reaches the IPv4 root servers.
Two servers that both lose two datagrams each (section 8.4) while the root is in fact reachable is
the price; the root servers are thirteen anycast services, and the result of that accident is one
failed discovery that says `RootUnreachable`, which is retryable.

Second, the inspector can remember that failure: `InspectorConfig::root_unreachable_ttl`, zero by
default. With a value above zero, a discovery that ends with `RootUnreachable` is noted with its
time, and until the value has passed every discovery from the root, of any zone and by any call
(`discover`, `discover_zone_of`, `observe`, `wait`, a link of `resolve`), fails at once with the
same cause and sends nothing. The error says so: `remembered` of `NoNameServers` is `Some(age)`, and
the detail gives the age and what the original failure said. A list that is still in the name-server
cache is returned as before, since no discovery runs for it. Nothing else is remembered: not a
discovery that the discovery timeout or the deadline of a call ended (the cause is then `TimedOut`,
and a deadline says nothing about the root), and no failure about a single zone. A root server that
gives a referral or an answer the walk takes clears what was remembered: that can only be a
discovery that was already under way when another one failed, and its answer is newer than the
failure (added 2026-12-07, after the application's review; before, the failure stayed for the whole
period). `Inspector::root_unreachable()` returns the age of what is remembered, or `None`, and asks
nothing, so an application can choose the source of a check before it starts.

Third, the error tells an intercepted root from a silent one (asked for on 2026-12-07 by the same
application, which reports the state of a network). `NoNameServers` has a field
`answered_unlike_a_root: bool`: with the cause `RootUnreachable`, true when at least one root
address answered the walk's question with a DNS message, and false when every root address that was
asked stayed silent or gave a network error. Any message that arrives from a root address in a walk
that then fails at the root is one a root server does not send: every question of a walk is about a
name at or below a top-level domain, a root server answers it with a referral toward the name or,
for the names above, with authority, and the walk takes both. So the messages that set the flag are
an answer without AA that is no usable referral (a resolver answering in the root's place), an
authoritative answer the rule above does not take, `REFUSED`, `SERVFAIL` and any other error code. A
timeout, a network error and a question that could not be sent (section 8.4) do not. The flag claims
only what the inspector sees, an answer a root server would not give, and not who gave it; some root
addresses may have been silent besides. It is the walk's own record of what came back, the same
knowledge that puts the kind `authoritative_below_a_top_level_domain` into the detail, now in a form
code can read. The remembered failure keeps the flag with its time and detail, so an error with
`remembered` set says the same as the one that was remembered. With any other cause the flag is
false. A field and not a new `DiscoveryFailure` variant: an application that matches
`RootUnreachable` today would stop seeing the intercepted case, which is a change of behavior; and
`DiscoveryFailure::RootUnreachable` is a unit variant of a `Copy` enum, which cannot gain a field
without breaking every pattern that names it. `NoNameServers` is `#[non_exhaustive]`, so a field is
additive.

Why it is in the crate and not in the application: the place where the failure is known is inside
every call that discovers, so an application could only do the same by wrapping each call and
keeping the state beside the inspector. Why it is off by default: section 8.3, step 7, promises that
a failed discovery is not cached, and an application that repeats a call after `RootUnreachable`
expects the root to be asked. An application that falls back to resolvers sets 60 s, which is what
the implementation it replaces used. What is remembered is the cause of the walk that failed, as
above: a walk for the address of one name server that got nothing from the root sets it too.

A known limit, kept on purpose (decided by the maintainer on 2026-12-07): discoveries that run at
the same moment are not coalesced, so each of them pays the detection itself (two root servers, each
up to its timeout) until the first one has finished; with `root_unreachable_ttl` set, every
discovery that starts after that is answered from the memory at once. Shared waiting state for a
rare failure mode was rejected as not worth its cost.

Not done, and why: no priming query; no memory of the addresses of name servers across discoveries
(the delegations are remembered, above, and the finished list is cached for `ns_cache_ttl`); no
parallel questions (above); no serving of stale delegations when a parent's servers do not answer
(it is a failure, retryable).

### 8.13 The zone of a name

`Inspector::discover_zone_of(name)` finds the zone an arbitrary name belongs to and that zone's name
servers, and returns them as a `Discovery` whose `zone` is the apex. Asked for on 2026-12-06 by an
application that checks names it is given (a mail exchanger, a PTR name, a subdomain, the target of
a CNAME) and does not know where their zones begin. `discover(zone)` is unchanged for callers that
know the apex.

This replaces a statement of the first design, "there is no walking up the labels: the name given
must be the zone". The reason for it was that discovery asked for the NS set of the name, and a name
inside a zone has none; finding the zone by asking for the NS set of each ancestor in turn costs a
question per label, and through a resolver it gives wrong results where an ancestor's NS answer
fails. Both are avoided by asking a different question. The answer to `name SOA` names the zone
without any climbing: a zone's servers answer it with the SOA record itself when the name is the
apex, and otherwise with a negative answer whose authority section holds the SOA of the zone (RFC
2308 section 3), and the owner of that record is the apex. That holds for a name that exists without
a SOA record, for an empty non-terminal and for a name that does not exist: in each case the servers
of the zone that would hold the name are the ones that answer.

How an answer to `name SOA` is read, in every mode (`zone_hint` in `discovery.rs`):

- A SOA record owned by the name: the name is the apex.
- A negative answer (NODATA, NXDOMAIN) whose authority section holds SOA records of exactly one
  owner, and the name is below that owner: the owner is the apex. A negative answer that names the
  asked name itself as the zone contradicts itself and is not used.
- The name is a CNAME, or the negative answer holds no such SOA: the answer says that the name is
  not an apex (a CNAME cannot stand at one) and does not say which zone it is in. The authority
  section of a CNAME answer is not read: a server or resolver that followed the CNAME describes the
  zone of the target there, which can be an ancestor of the name when one server answers for a
  parent and a child. The question is asked again for the name one label up. This is the only
  climbing there is, it is bounded at 8 steps, and one step is the usual case; a resolver that
  leaves the SOA out of its negative answers costs one question per label up to the apex, and no
  result beyond 8.
- Anything else (no answer, a refusal, a failure, an answer without the needed AA flag, a referral)
  says nothing, and the next server is asked.

By discovery:

- `Iterative`. The walk of section 8.12 is run for `name SOA`. It follows referrals down to the
  servers of the deepest zone cut at or above the name and ends at their authoritative answer, which
  is read as above, with one more condition: the zone named must be at or below the cut whose server
  answered (a server reached through the delegation of a cut does not speak for a zone above it).
  The deepest cut is not itself taken for the zone: a server that answers for a parent and its child
  gives no referral between them, and only the SOA of the answer tells the child from the parent.
  The NS set and the addresses of the zone are then established as in section 8.12, in the same
  descent, so the cuts and addresses already seen are reused; the cost over `discover` is usually
  one question. When the walk ends at a delegated zone none of whose servers answers for it, that
  zone is the deepest one known to hold the name: it is returned with the delegation's NS names and
  glue, as in step 1 of section 8.12, without asking the silent servers a second time, and it is not
  cached. A cut whose servers all have addresses the policy refuses ends the same way, as rows that
  are not asked with the reason. A name under a top-level domain that does not exist belongs to the
  root zone, whose servers answer for it.
- `Recursive`. The resolvers are asked `name SOA` with recursion desired, one at a time, and the
  first answer that says something about the name is read as above (AA is not required, as for every
  question to a resolver). Then steps 1 to 5 of section 8.3 run for the zone found. A resolver's
  negative answer carries the SOA of the zone that gave it, so one question finds the zone of a name
  at any depth.
- `Static`. The application gave the servers and not the zones, so "the zone of a name" is what
  those servers say: they are asked `name SOA` with recursion not desired, one at a time in the
  order of the list, and the first answer that says something about the name is read as above. The
  answer needs the AA flag unless `accept_static_without_aa` is set, which lets a stub that never
  sets the flag, or a resolver put into the list, name the zone. The result is that zone with the
  whole static list as its servers and `NsSource::Static`; nothing is cached, as for every use of a
  static list. A server that answers `REFUSED` for a name outside its zones is passed over, and when
  no server names a zone the result is `NoNameServers`. Rejected: taking the name itself for the
  zone when the servers name none, which would report a zone that nobody stated.

The search is part of the discovery: it runs within `discovery_timeout` and the deadline of the
call, counts against the 160 questions of a descent, asks one question at a time, and its questions
go through the address policy like the others. Errors are those of `discover`, with the name in the
`zone` field while the zone is not known. `NotDelegated` does not arise: every name belongs to some
zone. Once the zone is found, its NS set is asked of the servers that named it; servers that then
answer with authority that it has no NS set, or that it is a CNAME, contradict their own answer, and
that failure is `Other` (retryable), with the zone in the `zone` field. Before 2026-12-07 it came
out as `NotDelegated`, which an application reads as a statement about the name and does not retry.

The cache. The zone found for a name is kept beside the list of the zone (at most 256 names, the
oldest evicted; not for a static list; only when the list itself is cacheable), so a second look at
a name asks nothing, and a look at another name of a zone whose list is cached asks only for its
zone. Neither changes the age of the list: a list taken from the cache is not stored again, only a
list discovered by the call is stamped with the time of the call, and the entry of a name is as old
as the list it points to, so it expires with that list and not `ns_cache_ttl` after the name was
first seen. Neither is younger than the remembered cuts the zone was found through either (section
8.12, "Delegations remembered between discoveries"): the stamp is the basis of the oldest of them
when that is earlier. A steady flow of new names in one zone (a new challenge name per host, say)
therefore does not keep a list alive: `ns_cache_ttl` after its discovery the zone is discovered
again. The price is the one the list already has: a delegation created below the name while the
entry is fresh is not seen until it expires.

The result is a `Discovery` and nothing more: it already holds the apex, the servers and the source,
`observe_at` and `wait_at` take it, and the calls through `Within` give the search the deadline of
the check. Rejected: a second result type with the name and the way the zone was found (the caller
has the name, and the source says the way); a `DiscoveryFailure` for "the name does not exist" (the
zone of a name that does not exist is still an answer, and whether the name exists is what the
caller asks next, through `observe_at`).

Names of name servers in private address ranges. The address policy of section 8.3 is unchanged and
`allow_private_addresses` is still the switch for the private ranges. What a caller sees of a server
that is not asked: in a list, a row with `NameServer::not_asked` and the reason; in a round, an
`Answer::NotAsked` with the reason; in a link of `resolve`, the same row. On the way down from the
root, a cut all of whose glue is refused used to fail with "none of them has an address that can be
asked"; the detail now adds how many addresses the policy refused, for which reasons, and names the
switch.

The zone that answers a question: DS. A DS rrset is data of the parent zone, at the name of a
delegation (RFC 4034 section 5). The servers of the child zone are authoritative for that name by
the ordinary rules but do not hold the set; a server of the child only answers a DS question at its
apex with an authoritative "no data", and a resolver asks the parent's servers (RFC 4035 sections
3.1.4.1 and 4.2). So asking the servers of `discover_zone_of(name)` for `name DS` asks the wrong
servers whenever the name is a cut, and the answer looks like a valid absence. Added on 2026-12-09
with the typed DS record (decision 146):

- `discover_zone_for(question)`: the zone whose servers answer the question with authority, as a
  `Discovery` for `observe_at` and `wait_at`. For every type but DS it is `discover_zone_of` of the
  name. For DS it is `discover_zone_of` of the name's parent, which is exactly the right zone in
  every case and costs the same: when the name is a cut, the zone of its parent is the parent zone;
  when it is not, the zone of its parent is the name's own zone (no cut lies between the name and
  the apex above it), where a DS set would be ordinary data of that zone, as for any other type; a
  parent and child served by the same servers make no difference, since the parent's servers answer
  a DS question from the parent's data (RFC 4035 section 3.1.4.1). The root has no parent and no DS
  rrset: `InvalidInput`, nothing sent. With a static list the zone is what the list's servers say
  for the parent, and the servers are the list.
- `observe`, `wait` and their `_at` forms refuse a DS question at the apex of the zone they ask
  (`InvalidInput`, before anything is sent), the root's included: such a round asks the child's
  servers, whose "no data" would satisfy an `Absent` or empty `Exact` expectation that the parent
  contradicts. A DS question below the apex is asked as any other.
- `resolve` finds the zone of each name of its walk by the same rule (section 8.14), and refuses DS
  at the root.

Rejected: answering a DS question in `observe(zone, …)` at the apex from the parent's servers, which
would make one round ask two server sets and break the rows' one-server-per-row shape; an extra
discovery for DS that first finds the name's own zone and climbs only when the name is an apex,
which costs a second search for the same result.

### 8.14 A question followed through CNAME links

`Inspector::resolve(question)` asks a question at the authoritative servers of the zone its name
belongs to and follows CNAME records, also into other zones, until a name answers the question
itself. Asked for on 2026-12-06 by the same application: `observe` reports `Answer::Cname` and stops
(section 8.9), which is right for a wait and not enough for a zone check that has to show the
administrator where an answer came from.

For each name, starting with the name of the question: `discover_zone_for` finds its zone and
servers (for DS the zone of the name's parent, section 8.13), `observe_at` asks every server the
question at that name, and when the servers answer with a CNAME the walk goes on at the target. The
result, a `Resolution`, holds one `ChainLink` per name asked (the name, the `Discovery` of its zone,
the answer of every server in the order of the list, and the target followed) and a `ChainEnd`:

| `ChainEnd`      | Meaning                                                                                   |
| --------------- | ----------------------------------------------------------------------------------------- |
| `Answered`      | no server of the last name answers a CNAME; its rows are the answers (`answers()`)        |
| `Loop`          | a target is a name already asked                                                          |
| `TooLong`       | more links than `max_cname_links`                                                         |
| `Conflict`      | the servers of the last name answer with different CNAME targets                          |
| `InvalidTarget` | a target cannot be an owner name                                                          |
| `Failed`        | the zone or servers of a name were not found; holds the error of `discover_zone_of` there |
| `Stopped`       | the `StopSignal` of the view fired; the links walked are kept (section 8.15)              |

One walker. The rules of the chain are those of `dns01::follow_cname`, which `resolve` runs with a
private `CnameLookup` that does the asking and keeps the rows: a chain of exactly `max_cname_links`
links is followed to its end, one more is `TooLong` after the name at the limit was asked and before
the next would be, and a target equal to any name already asked, the first included, is `Loop`.
There is no second implementation of the limit or of loop detection. The limit is
`InspectorConfig::max_cname_links`, default 8 (`dns01::CNAME_CHAIN_MAX`), at most 16; it is a
setting of the inspector rather than a parameter of the call so that the signature stays one
argument, and because the limit bounds load on servers the application does not run.

Servers that disagree. A CNAME is followed when at least one server of the zone answers it and no
server names another target. A zone in which one server has the CNAME and another still has a record
at the name, or does not answer, is therefore followed, and nothing is hidden: the link holds every
server's row, and `ChainLink::servers_agree` is false when two servers said different things about
the name (a CNAME against data or no data, different targets, different record sets; TTLs are not
compared; a server that said nothing, by a timeout, a refusal or a failure, is not a disagreement
and its row shows what happened). Two different targets end the walk with `Conflict`, because there
is no rule by which to choose. Rejected: stopping at the first disagreement (during a change of a
zone the application would see no answer at all where the administrator needs to see both); a quorum
as in section 8.7 (that lookup decides where a secret-bearing record is published and fails closed;
this one reports what the servers say).

Errors. `Err` is `InvalidInput` only, for a type that cannot be asked and for DS at the root, before
anything is sent. Everything else is in the `Resolution`, because the links already asked are the
result an administrator needs when the chain breaks at its third name.

Cost and time. Each name costs one discovery (bounded by `discovery_timeout`; from the cache when
the zone was seen) and one question per server of its zone; a name that is a CNAME costs one more
question in the discovery, for the name above it (section 8.13). `Within::resolve` gives the whole
walk one deadline: the discovery of every name and every question share it. A walk cut by the
deadline ends where it is: `Answered` with `Timeout` rows when the question was out, or `Failed`
with a discovery whose cause is `TimedOut` when the next zone was being looked for, and the links
before it are kept.

With a static stub every question of the walk goes to the stub: the zone of each name is asked of
the static list (section 8.13) and so is the question.

### 8.15 Stopping a call at a safe point

The inspector observes the crate's cooperative stop (section 3.9; decided by the maintainer on
2026-12-09). An application that stops its provider calls on shutdown through a `StopSignal` gives
the inspector the same signal, so that one shutdown also ends a wait for propagation, which is the
longest call of the crate (its length is `WaitOptions::timeout`, with no ceiling), and keeps what
the call had gathered. Before, the application could only drop the future, which loses the rows of
the last round and the links of a chain, or bound the call with `Inspector::within`, whose deadline
is fixed when the view is made and cannot be brought forward.

**API.** `Within::with_stop(self, StopSignal) -> Within` adds a signal to a view, and
`Inspector::with_stop(&self, StopSignal) -> Within` is a view with a signal and without a deadline
of its own; `inspector.within(budget).with_stop(signal)` gives both. `Within::is_stopped` says
whether a signal of the view has fired. A view given several signals observes each. The view takes
the signal by value, as `Stoppable::new` does, so `Within` is `Clone` and no longer `Copy` (a handle
of a signal is an `Arc`). Rejected: a `StoppableInspector` type that repeats every method (`Within`
already carries a bound through every call and implements `CnameLookup`); a parameter on every
method (a breaking change to each); borrowing the signal (it would tie the view to the scope of the
signal, unlike `Stoppable`). The grace period of a signal changes nothing: the inspector only reads
and has nothing to settle.

**Mechanism.** That of the clients (`src/stop.rs`): every call of a view with signals runs inside
`stop::run_all`, which puts a scope in the thread-local slot around each poll of the call's future;
the inspector hands no work to another task (`buffered`, `join_all` and `FuturesUnordered` run in
the task of the call), so the code inside sees it. Without a signal nothing changes: no scope, and
every check is a no-op.

**Safe points.** Every one is a read, so there is no settling section, nothing is "maybe applied"
and nothing is left half done:

1. the start of the call (rule 10 of section 3.9): a call whose first poll finds the stop fired
   sends nothing;
2. before each question (`Engine::ask_reply`, an explicit point): the question is not sent and is
   `Answer::Stopped`, without a query event; this is also the point before each step of a discovery
   from the root, whose steps are questions asked one at a time;
3. each question in flight, raced against the signal (`stop::interruptible`): it is abandoned, its
   socket closed, and its query event says `canceled`, as for a dropped question;
4. each discovery (`Engine::within_bounds`), raced against the signal like the discovery timeout: it
   is abandoned and nothing of it is cached. The walk publishes referrals to shared cut memory only
   when discovery finishes without a stop or timeout. Later discoveries use the original referral
   timestamps to determine how long the cuts live. A stop that fires inside the poll of a step makes
   the walk's own test of the end (`Descent::expired`) true, so the walk remembers neither an
   unreachable root nor the failure of a remembered cut on the strength of questions it did not
   send;
5. before each round of a wait (an explicit point) and the pause between two rounds, which ends at
   once;
6. before each name of a chain of `resolve` (an explicit point), and for `follow_cname` over a view,
   the start of each link's lookup.

The explicit points are on the list of `every_explicit_point_is_on_the_list` (`src/stop.rs`), and
`a_stop_at_each_explicit_point_ends_the_call_there` (`src/inspector/stop_tests.rs`) stops a wait and
a chain at each of them in turn.

**Results.** A question the stop cut is `Answer::Stopped`, a new variant (`Answer` is
`#[non_exhaustive]`): not `Timeout`, because a stopped question says nothing about the server, and a
reader of a row has to tell the two apart without knowing how the call ended. It satisfies nothing.
A call whose questions all had their answers before the stop returns what it would have returned
without it (rule 5 of section 3.9), a satisfied wait included. Otherwise:

| Call                                           | Stopped result                                                                |
| ---------------------------------------------- | ----------------------------------------------------------------------------- |
| `wait`, `wait_at`                              | `InspectorError::Stopped` with `report`: the last round's, or the cut round's |
| `observe`, `observe_at`                        | `InspectorError::Stopped` with `rows`: those of the cut round                 |
| `discover`, `discover_zone_of`, `name_servers` | `InspectorError::Stopped`                                                     |
| `resolve`                                      | `Ok` with `ChainEnd::Stopped` (name, cause, detail) and the links walked      |
| `query_server`, `query_recursive`              | `Answer::Stopped` for each question without an answer                         |
| CNAME lookup                                   | a `LookupError` that says the lookup was stopped                              |

`InspectorError::Stopped { cause, detail, report, rows }` is a new variant of a `#[non_exhaustive]`
enum. `cause` is the crate's `StopCause`; `detail` a constant naming the safe point; `report` is
`None` when the wait stopped before its first round ended; `Report::deadline_reached` is false in
it. `is_retryable` is true, as for `Error::Stopped`. The error of a call that observed a stop is
`Stopped` whatever the code after the safe point made of it (a discovery that failed for want of the
answers the stop cut), the rule of `stop::conclude` for the clients. `ChainEnd::Stopped` keeps the
walk in its `Ok` form, as the deadline does: when the stop cut the round of a name, that name is the
last link, with the answers that arrived; when it came before the name was asked, the name is the
target of the last link. `Error::Stopped` is not reused: the inspector's calls return
`InspectorError`, and the inspector has no `maybe_applied` or `unsettled` to report.

**The deadline of the view and the stop compose.** The earlier of the view's deadline
(`Inspector::within`) and the signal's deadline, or the signal fired before either, ends the call.
The view's deadline ends it as section 8.11 describes (`Timeout` rows, `deadline_reached`, a
discovery `TimedOut`); the signal ends it as above, with the cause `Deadline` for its deadline. At
the same instant the stop wins, as it wins a tie at a wait of a client. `Within::remaining` counts
the view's own deadline only. The comparison uses the actual fire instant and deadlines, even when
the future is first polled or resumes after both events. On a poll that observes an elapsed
deadline, a pending exchange or discovery times out before it is polled again. Answers returned by
preceding polls stay in the results.

**A dropped future** stays what it was: every inspector future is cancel-safe, a stop only ends the
call earlier and in the same state, and a signal that fires after the drop reaches nothing.

### 8.16 Readiness

`Inspector::wait_ready(zone, expectation, original_name, policy, options)` and `wait_ready_at` with
a `Discovery` in place of `zone`, also on `Within`, combine an authoritative wait with an optional
recursive and stability check for a single expectation of any record type. For DNS-01 the
expectation names the TXT owner in the actual provider's zone; `original_name` is the challenge name
before CNAME following. One `Condition::Present` holding all required values permits unrelated TXT
values while requiring the values together.

For a nonzero policy, the first `required_resolvers` configured resolvers are selected before the
rounds. Each round asks them for the expectation's record type at the original name only after the
authoritative stage succeeds. The caller is responsible for selecting resolvers with suitable
operator diversity. Full agreement starts one stability window at completion of the round; a
successful poll must start at or after its end to complete the wait. With zero `stable_for`, the
first full agreement succeeds. Any failed round resets the window; losing a previously counted name
server fails the authority stage and skips the recursive stage. These sampled answers do not
guarantee continuous agreement or the answer seen by another resolver or a CA.

The nonzero policy's strict timeout includes discovery and is limited by an earlier `Within`
deadline, and can expire before the first round. `Report::elapsed` includes discovery for a nonzero
policy. `max_questions` counts one authority question and one recursive question if resolvers are
required; `max_questions_per_round` counts sendable name servers plus required resolvers. The
bounded diagnostics in `Report::readiness` are also carried by wait timeout or stop reports;
discovery errors retain their existing result without a wait report. `ResolverReport::answer` is
`None` for a skipped recursive stage, not a timed-out query. `ReadinessReport` records the
resolvers, the first agreement, the active window, confirmed duration, reset count and last reset.
Its times are offsets from operation start; confirmed duration ends at the start of the latest
successful round. A zero-duration, zero-resolver policy delegates to legacy behavior without extra
TXT queries. Existing `wait` and `wait_at` do not change. The provider recommendation is separate
from the propagation timeout (section 2.5), not a sleep to add after it.
