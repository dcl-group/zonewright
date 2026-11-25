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
- The name servers of a zone are found by asking configured recursive resolvers for the zone's NS
  set and the servers' addresses, or are given by the application. Iterative descent from the root
  is not implemented. It cannot see zones that exist only inside an organization, needs a maintained
  list of root servers and a fallback for networks that intercept port 53, and is several times the
  code; and the caller of this API already knows the zone, which is the question descent answers.
  Its one advantage, independence from a resolver's cache after a re-delegation, is covered by
  letting the application pass the server list (`NsDiscovery::Static`) and by not caching failures.

No `hickory` type appears in a public signature. Record values are produced by this crate's
normalization, never by a dependency's `Display`.

### 8.2 Public API

The module `zonewright::inspector` is compiled with the feature `inspector`. Its public items, by
source file under `dev/zonewright/src/inspector/`:

- `src/inspector/mod.rs`:
  - `Inspector` with `new`, `name_servers`, `query_server`, `query_recursive`, `observe` and `wait`.
  - `Question` (`new`), `Answer` (`records`), `Condition`, `Expectation` (`new`). `Question` and
    `Expectation` are `#[non_exhaustive]` structs with public fields: an application builds them
    with `new` and reads the fields. `Answer::Records` is a `#[non_exhaustive]` variant;
    `Answer::records` builds one, sorted and without duplicates, for an application's tests of its
    own code.
  - `InspectorError` (variants `Config`, `InvalidInput`, `NoNameServers`, `TooManyNameServers`,
    `Timeout`, each `#[non_exhaustive]`) with `is_retryable`. The errors are produced by the
    inspector only, so they have no public constructors.
- `src/inspector/config.rs`:
  - `InspectorConfig` and its `Default`. Every field carries its default and its range in its
    rustdoc; the limits of the section 8.8 table are the fields `resolvers`, `query_timeout`,
    `ns_cache_ttl`, `max_servers`, `discovery_timeout`, `max_questions` and
    `max_questions_per_round`.
  - The constants `InspectorConfig::QUESTIONS_CEILING`,
    `InspectorConfig::QUESTIONS_PER_ROUND_CEILING` and `InspectorConfig::QUESTIONS_IN_FLIGHT`.
  - `PUBLIC_RESOLVERS`, `NsDiscovery`, `IpFamilies`.
  - `NameServer` (`new`, `query_addr`), `NotAsked`, `AddressRefusal`. `NotAsked` and
    `AddressRefusal` have `as_str` and `Display`.
- `src/inspector/wait.rs`:
  - `WaitOptions` (`new`, and the constant `WaitOptions::MIN_INTERVAL`), `ServerReport`, `Report`.
    The default and the range of `interval` and `jitter_percent` are in their rustdoc.
- `src/inspector/cname.rs`: `impl crate::dns01::CnameLookup for Inspector`.

Not stated in the rustdoc:

- `AddressRefusal` is the reason set of step 4 of section 8.3.

All durations are `std::time::Duration`. Strings in `Answer::Failed` and in the error details are at
most 512 bytes without control characters.

`InspectorError::is_retryable` answers whether repeating the same call later can succeed without a
change of the configuration, the request or the zone's delegation:

| Variant              | Retryable                                                                  |
| -------------------- | -------------------------------------------------------------------------- |
| `Config`             | no: the configuration has to change                                        |
| `InvalidInput`       | no: the request has to change                                              |
| `NoNameServers`      | yes: the usual causes pass, and a failed discovery is not cached           |
| `TooManyNameServers` | no: the delegation or the limits have to change                            |
| `Timeout`            | yes, unless the report holds a server that was waited for and is not asked |

`NoNameServers` is also what a name that is not a delegated zone produces, every time; the error
does not tell that from a resolver that did not answer, so an application bounds its repeats. A
`Timeout` is not retryable when a later wait cannot succeed either: with
`ignore_unaskable_name_servers` off, when any row of the report is a server that is not asked; with
it on, when every row is. The rule reads the report and nothing else, so it describes the servers
that wait started with.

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

`NsDiscovery::Recursive`, for a zone:

1. Ask each resolver in order, one at a time, for `zone NS` with recursion desired. Use the first
   answer that contains at least one NS record whose owner is the zone itself; records with any
   other owner are ignored. A negative answer, an empty answer or a failure moves on to the next
   resolver. If no resolver yields a set: `NoNameServers`. There is no walking up the labels: the
   name given must be the zone.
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
     prefix.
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
   whatever a failed discovery found before it failed, are not. Concurrent discoveries of one zone
   are not merged; each is bounded on its own.

`NsDiscovery::Static` uses the given list as is, without the address filter and without the cache:
the application chose those addresses. It serves hidden primaries, split-horizon setups and tests.
More entries than `max_servers`, or an entry that is not asked (no address, or `not_asked` set), is
`InspectorError::Config`.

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

`wait`:

1. Validate: 1 to `max_questions` expectations, every name within the zone, `interval` at least
   `WaitOptions::MIN_INTERVAL` (1 s; with the largest jitter the shortest pause is 500 ms; a round
   can ask up to `max_questions_per_round` questions of servers the application does not run),
   jitter at most 50, the expected values valid. All of this happens before discovery, so an invalid
   request sends nothing. Discover the servers.
2. A round asks every server that is asked every question, at most 128 questions at a time (each
   bounded by `query_timeout`, each holding one socket), evaluates the expectations and builds the
   report, with a row for every server that is not asked (section 8.2).
3. If every server satisfies every expectation in this round: `Ok(report)`. With
   `ignore_unaskable_name_servers`, "every server" is every server that is asked, and at least one
   server must be asked: a zone none of whose servers can be asked never succeeds and runs to the
   timeout. Only a server that is not asked for a reason known before any query (`NotAsked`) is left
   out; a server that was asked and timed out, refused, failed or disagreed always counts. A success
   with servers left out is logged at `WARN` with their number. The option exists for zones such as
   one with an IPv6-only name server observed over IPv4; it is off by default because a resolver
   elsewhere may ask exactly the server that was left out.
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
| Network exchanges per round                 | at most 3 × `max_questions_per_round`                                                  |
| Time for one round                          | at most `ceil(max_questions_per_round / 128) × query_timeout`; 24 s with the defaults  |
| Questions of a round in flight at once      | 128                                                                                    |
| Pause between rounds                        | `interval` ≥ 1 s, ± up to 50 % jitter                                                  |
| Network exchanges per question              | 3 (a datagram with EDNS, one without, one TCP exchange)                                |
| Sockets per question                        | one new UDP socket for both datagrams, then one new TCP connection; one open at a time |
| Time per question                           | `query_timeout`, default 3 s                                                           |
| CNAME links (in an answer, in a chain)      | 8, with loop detection                                                                 |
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
  This holds for answers that are not followed: from a name server, and in the CNAME lookup. Where a
  chain inside a resolver's answer is followed (`query_recursive` and the address lookups of
  discovery, section 8.4), the response code describes the last name of the chain (RFC 6604), so a
  chain that ends at a name that does not exist is `NxDomain`, and one that ends at a name without
  the asked type `NoData`, both about that last name. The waits never follow a chain.
- An error answer without a question section is accepted when its ID matches the query; otherwise a
  FORMERR answer to an EDNS query could never trigger the retry without EDNS. The same holds for a
  NOERROR answer with the TC flag, which otherwise would end in a timeout instead of the TCP retry.
- A UDP reply that cannot be decoded or exceeds the size bound is a failed query when it carries the
  ID of a query of the question that is open, and is ignored otherwise. A TCP reply that does not
  match the query, and a failed TCP retry after a truncated UDP answer, are failed queries.
- The address policy of section 8.3, step 4, is the implementation's reading of the IANA registries
  as updated 2025-10-09.
- The wait timeout counts from the first round of queries, after discovery; discovery has its own
  deadline.
- Refused as invalid input: jitter above 50 percent, an interval below 1 s, expected values that
  have no wire form for the question's type, pseudo-types and meta-types, more than `max_questions`
  questions in a call or more than `max_questions_per_round` in one round. Refused as configuration
  errors: zero timeouts, `max_servers` of zero, `max_questions` outside 1 to 256,
  `max_questions_per_round` below `max_questions` or above 8192, more than 16 resolvers, a resolver
  listed twice, recursive discovery without resolvers, an empty static list, a static list longer
  than `max_servers` or with an entry that is not asked, and a resolver or static name-server
  address with port 0, the unspecified address or a multicast address (section 8.3).
- The values of an answer are deduplicated and sorted; a TTL with the high bit set is read as zero
  (RFC 2181 section 8); in `wait`, identical questions are asked once per round (`observe` asks each
  question it is given).

### 8.10 Tracing and testing

Events, target `zonewright::inspector`:

- `DEBUG`, one per question: server address, record type, recursion flag, answer kind and duration.
  No question name and no record value. A question that is dropped before it has an answer emits the
  event at the drop, with the kind `canceled` and the time up to the drop, from a guard the question
  holds while its exchange runs, as the operation event does for a dropped call (section 5.6). Such
  questions are the ones still under way when a CNAME lookup is decided (section 8.7), which since
  the lookup asks every resolver at once is the usual case for the resolvers behind the two that
  decide, and the ones in flight when the application drops a call. The query may have reached the
  server, so its log has an entry the events would otherwise not explain. A question whose future is
  never polled has sent nothing and emits nothing.
- `WARN`, one per discovered name server that is not asked: the zone, the NS name, the address when
  there is one, and the reason.
- `WARN`, one per wait that succeeds with servers that are not asked left out (section 8.6): the
  zone, the number left out, the rounds and the elapsed time in milliseconds.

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
