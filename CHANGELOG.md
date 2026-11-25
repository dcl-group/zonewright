# Changelog

All notable changes to this crate are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) as Cargo applies it.

## Unreleased

Nothing yet.

## 0.3.1 - 2026-11-25

Compatible with 0.3.0.

### Changed

- A method of `AnyProvider` builds the selected client's future on the heap: one allocation per
  operation. Calling a client directly allocates nothing extra.
- An application that boxed the calls (`Box::pin`) or ran them on a larger stack to work around
  0.3.0 can remove that.

### Fixed

- The futures of the provider operations are small again. In 0.3.0 each layer that runs an operation
  (the operation event, the record of applied writes, the listing's byte count, the token exchange
  of a request, OVHcloud's refresh and nic.ru's staging) held its own copy of the work. An
  `AnyProvider` future was 28 to 52 KB, and in a debug build an add and remove of a TXT value needed
  about 1.9 MiB of stack, which overflowed the 2 MiB threads of tokio and of the test harness in
  applications. The layers now build the work in place and hold it once. `AnyProvider` futures are
  32 to 64 bytes, client futures at most 4.5 KB (smaller than in 0.2.4), and the same calls pass on
  a 512 KiB thread in a debug build.
- Proving an application's future `Send` when it awaits `AnyProvider` calls inside a few of its own
  `async fn` layers no longer exceeds the default `recursion_limit`. Nightly compilers reported that
  as the future-incompatibility warning `recursion_depth_exceeding_limit`.

## 0.3.0 - 2026-11-25

Incompatible with 0.2. It includes the changes of 0.2.4. This summary names the changes an
application may have to act on; each is described under the heading given, "Changed" where none is
given, with what to change.

What can break a build. In `zonewright`, one change: the inspector's `Question` and `Expectation`,
the variants of `InspectorError` and the variant `Answer::Records` are `#[non_exhaustive]`, so a
pattern that names one of the variants ends in `..`, and a struct literal of `Question`,
`Expectation` or `Answer::Records` becomes `Question::new`, `Expectation::new` or `Answer::records`.
The field `maybe_applied` that the variants of `Error` gain breaks no build: the variants were
`#[non_exhaustive]` already. In `zonewright-mock`, one: a dependency written with
`default-features = false` has to name the features it needs ("Added").

Input that is now refused. `Inspector::new` refuses a resolver or static name-server address with
port 0, the unspecified address or a multicast address, and a resolver listed both as an IPv4
address and as its IPv4-mapped IPv6 form. `RecordData::parse` refuses text in which a closing quote
is directly followed by another character, and `RecordData::from_wire` refuses SVCB and HTTPS data
whose `mandatory` keys are out of order. `RecordData::parse` reads the value of an SVCB or HTTPS
parameter written `key<number>` as wire-form octets also when the key has a name, so `key3=443` is
refused. `TargetName::parse` refuses a label that mixes a literal non-ASCII character with an escape
("Fixed"). A client built with a context whose proxy is a `socks5h://` proxy refuses an endpoint
whose host name does not fit its handshake ("Fixed"). A stored configuration written as a JSON array
is refused. OVHcloud refuses a write that would give a name more than 1000 records of a type, the
most its read takes.

Another error or result for the same situation. `TargetName::from_wire` reports a truncated name, a
compression pointer and trailing data with variants of their own, no longer as `BadLabelLength`.
Several zones of one name are `Error::Config` in every client: they were `Error::Protocol` at
Cloud.ru and `Error::Rejected` at nic.ru, and Selectel v2 and Cloudflare used the first zone listed.
Porkbun is the exception: two domains in the answer to an exact-match request contradict its
specification and stay `Error::Protocol`. An HTTP answer over the size limit is `Error::Transient`
when its status is 5xx and `Error::RateLimited` when it is `429`; both were `Error::Protocol`. At
Selectel v2, Gcore and EdgeCenter a `set_rrset` without a TTL of a name whose records of the type
are all disabled gives the set the client's `ttl`, where it kept the TTL of the disabled records. A
`503` that asks for a wait of more than 30 seconds is not repeated, and a shorter wait it states is
kept. A listing fails with `Error::Protocol` when it passes 64 MiB or names a cursor it named
before. The inspector's CNAME lookup fails on an answer of a resolver that arrives and cannot be
read, where it passed that resolver over, and a referral from a resolver is `Answer::Failed`, where
it read as no data. Two `Caa` values whose tags differ only in case are equal, and Gcore, EdgeCenter
and Azure DNS read a CAA record with an upper-case tag as canonical data. `SkippedRrset::type_name`
replaces every character outside printable ASCII, where it removed control characters only. Three
clients name a missing settings key in another error text. Under "Fixed": DigitalOcean creates a TXT
value in a set whose listing states no TTL with the client's `ttl`, more answers that quote a
credential in an encoding have their error detail replaced by the "withheld" text, an operation
after `list_zones` fails with `Error::Config` or `Error::Rejected` where the listing showed that its
zone's name is now ambiguous or its zone unusable, Cloudflare answers `Error::Conflict` instead of
`Error::Rejected` for a create refused in a 2xx envelope when another writer created the value,
Timeweb Cloud refuses a record plan it cannot complete before its first request, the RFC 2136 client
answers `Error::Rejected` for a replacement of an rrset at a name that also holds a CNAME, where the
server left the name without the rrset, and Route 53's TXT value operations read a value written
with an octal escape or as strings with nothing between them as `get_rrset` does.

Timing and load. The RFC 2136 client divides `connect_timeout` among the addresses of its server, so
the first address has a share of it. A write that completes through a polled operation (Hetzner,
Route 53, Google Cloud DNS, Yandex Cloud, Cloud.ru) goes on through a poll that is throttled or
lost, where it ended with `Error::Transient`, and one wait between polls can be 30 seconds: an
operation whose every poll is told to wait can last 29.5 or 59.5 minutes. OVHcloud makes four
requests at a time for the records of a read. The inspector sends a question a second time when half
of `query_timeout` has passed without an answer, so a slow server receives it twice, and its CNAME
lookup asks every resolver at once, where it stopped at the first two that agreed. A token a client
obtained is kept for at least 30 seconds, whatever lifetime is stated for it.

Events. The operation event has a new `outcome`, `canceled`, and the inspector's query event a new
`answer`, `canceled`, both for a call or question that is dropped ("Added"). The acme-dns `WARN`
event has the target `zonewright::acme_dns`.

`zonewright-mock`. A dropped DNS, RFC 2136 or proxy mock closes its open connections. Under "Fixed":
a panic in an HTTP mock is answered `500`, and one in the RFC 2136 or the DNS mock `SERVFAIL`,
instead of closing the connection; the Route 53 mock refuses an `UPSERT` of a CNAME at the zone
apex; the Selectel v2 mock no longer answers `204` for a `PATCH` it did not apply; and the deSEC,
DigitalOcean, Cloudflare, Yandex Cloud and Porkbun mocks refuse input they used to take (a record
list over its size limit, a delete of an SOA record, filters they do not apply).

### Added

- The operation event (`DEBUG`, target `zonewright::operation`) is also emitted for a call whose
  future is dropped before it completes, for example by the application's own timeout: when the
  future is dropped, with `outcome` `canceled` and the time up to the drop. Before, such a call
  emitted no operation event, although its requests, a write among them, may have been sent.
  `canceled` is a new value of the `outcome` field, next to `ok` and the identifiers of `ErrorKind`;
  a subscriber that maps every outcome to an error kind has to let it through. A future that is
  dropped without ever being polled emits nothing.
- Inspector: the query event (`DEBUG`, target `zonewright::inspector`, message `dns query`) is also
  emitted for a question that is dropped before it has an answer: at the drop, with `answer`
  `canceled` and the time up to the drop. Such a question is the one to a resolver that a CNAME
  lookup no longer waits for once its result is known, and every question in flight when the
  application drops a call. Before, it had no event, although the server may have received its
  query; since the CNAME lookup asks every resolver at once, that was the usual case for the
  resolvers behind the two that decide. `canceled` is a new value of the `answer` field, next to the
  kinds of `Answer`; a subscriber that maps the field to those has to let it through.
- `Error::maybe_applied()`: whether the call that failed may have changed the provider's state.
  `false` means that it certainly changed nothing: the failure came before the write, the write was
  never sent (no connection could be established), or the provider refused it and no request of the
  same call had been applied before. `true` means that the outcome is unknown: a timeout or a broken
  connection after the request was written, a 5xx answer, a redirect in answer to a write, an answer
  to a write that cannot be interpreted, a provider-side operation that was still running, could not
  be looked at or was reported as failed after the provider had accepted the write, and any error at
  all after an earlier request of the same call was applied or may have been. Before,
  `Error::Transient` said only that the outcome of a write "may be unknown", and an application had
  to treat a request that never left the machine like a write that may have happened. The flag
  belongs to the call, not to the kind of the error: every variant of `Error` that a call can return
  has the field `maybe_applied` (all but `NotCompiled`, the error of building a client), so a
  refusal can say `true`. It does for a write of several requests that is refused part-way
  (`Capabilities::atomic_rrset_write` is false), and for a delete the client repeats whose first
  attempt got no answer and whose repeat is answered 429, 401 or 403. Beget, reg.ru and nic.ru
  answer a refused write with status 200 and state the error in the body; at these three a refusal
  of a write says `true` as well. A failed read answers `false`, with two exceptions: nic.ru's reads
  first commit or roll back what an unfinished write of the same process left staged, and OVHcloud's
  `get_rrset` and `list_rrsets` first send the zone refresh an earlier write of the same client
  still owes; such a read answers `true` when that request may have been carried out and `false`
  when the provider refused it (at nic.ru, which sends it up to three times, when every attempt was
  refused). An RFC 2136 update answered with the TSIG error BADKEY or BADSIG and an empty MAC says
  `true` too: RFC 8945 requires that answer to be unsigned, so the client cannot verify that the
  server sent it. `Error::with_maybe_applied` sets the flag for an implementation of `Provider`
  outside the crate; of the constructors, `Error::transient` and `Error::protocol` build the error
  with the flag set and the others with it unset.
- `rfc2136`: the setting `max_transfer_mib` (`Rfc2136Config::max_transfer_mib`, 1 to 1024,
  default 64) is the most a zone transfer, which is how `list_rrsets` reads a zone, may take on the
  wire, in MiB: every octet read from the connection in one attempt counts, the length prefix of
  each message included. A transfer that goes beyond it fails with `Error::Protocol` naming the
  setting. The records held once decoded are bounded at four times the value; on a target with
  32-bit pointers 1024 is refused (`Error::Config`), since four times it does not fit the address
  space. Before, 64 MiB and 256 MiB were constants, so a zone that did not fit could not be listed
  and the bound could not be lowered. A stored configuration without the key behaves as before.
  `Rfc2136Config` is `#[non_exhaustive]`, so the new field breaks no build.
- Inspector: `InspectorError::is_retryable()` says whether repeating the same call later can succeed
  without a change of the configuration, the request or the zone's delegation. `Config`,
  `InvalidInput` and `TooManyNameServers` answer `false`. `NoNameServers` answers `true`: a resolver
  that did not answer and the discovery timeout pass, and a failed discovery is not cached; a name
  that is not a delegated zone fails the same way every time, so an application bounds its repeats.
  `Timeout` answers `true` when every name server the wait waited for was asked, and `false` when
  its report holds a server that was waited for and cannot be asked (any such server with
  `WaitOptions::ignore_unaskable_name_servers` off; with it on, the case that no server of the zone
  can be asked): no wait on the zone succeeds while discovery finds the same servers.
- Inspector: `Answer::records(ttl, records)` builds an `Answer::Records`, sorted and without
  duplicates as the inspector reports one, for an application's tests of its own code.
- `zonewright-mock`: cargo features. Every provider mock is behind a feature with the name of the
  provider's feature in `zonewright` (`cloudflare`, `route53`, `rfc2136`, …), `http` holds
  `MockServer`, `RequestLog`, `Fault`, `Faults`, the re-export of `axum` and `echo`, `dns` holds
  `dns::DnsMock` and `link`, `proxy` holds `proxy::ProxyServer` and `socks::SocksServer`, and `all`
  enables every one of them. `all` is the default feature, so an existing `[dev-dependencies]` entry
  gets what it got before and no build changes. A test build that needs a few mocks writes
  `zonewright-mock = { version = "…", default-features = false, features = ["cloudflare", "dns"] }`
  and no longer compiles the other mocks; `axum`, `serde_json`, `serde`, `aws-lc-rs`, `base64`,
  `roxmltree` and `hickory-proto` are optional dependencies now, each built only with the features
  that use it. Before, the crate had no features and every dependent compiled all of it. An
  application that already names the crate with `default-features = false` has to add the features
  of the mocks it uses.
- `zonewright-mock`: `rfc2136::Fault::empty_mac` sends the TSIG record of an answer with an empty
  MAC. With `rcode(NOTAUTH)` and `tsig_error(BADKEY)` or `tsig_error(BADSIG)` it is the unsigned
  error answer of RFC 8945 section 5.3.2 for a request the mock would have accepted.

### Changed

- Inspector: `Question`, `Expectation`, every variant of `InspectorError` (`Config`, `InvalidInput`,
  `NoNameServers`, `TooManyNameServers`, `Timeout`) and the variant `Answer::Records` are
  `#[non_exhaustive]`, so that a field added to one of them later breaks no build. This breaks code
  written against 0.2 in two places:
  - A pattern that names one of these variants has to end in `..`:
    `Err(InspectorError::Timeout { report, .. })`, `InspectorError::Config { detail, .. }`,
    `Answer::Records { ttl, records, .. }`. A pattern that already ended in `..` is unchanged.
  - A struct literal no longer compiles outside the crate. `Question { name, rtype }` becomes
    `Question::new(name, rtype)`, `Expectation { question, condition }` becomes
    `Expectation::new(question, condition)`, and `Answer::Records { ttl, records }` becomes
    `Answer::records(ttl, records)`. The fields stay public and can be read and assigned.

  `InspectorError` values come from the inspector only and have no constructors; an application that
  built one in a test has to obtain it from a call instead.

- Inspector: `Inspector::new` refuses a configured address no query can be sent to, with
  `InspectorError::Config` naming the address: an entry of `InspectorConfig::resolvers` or of
  `NsDiscovery::Static` with port 0, the unspecified address (`0.0.0.0`, `::`) or a multicast
  address, also when written as an IPv4-mapped IPv6 address. Before, such a configuration was
  accepted and every question to that address failed or ran to `query_timeout`, so a mistyped or
  unset address showed only as a discovery that failed or a wait that timed out. Loopback,
  link-local and private addresses are accepted as before. On Linux a query to `0.0.0.0` reaches the
  host itself, so a configuration that named a resolver on the same host that way worked; it has to
  name `127.0.0.1` or `::1` instead. `Inspector::query_server` takes its address per call and is
  unchanged.
- `Inspector::new` answers `InspectorError::Config` ("a resolver is listed more than once") when
  `InspectorConfig::resolvers` holds one resolver both as an IPv4 address and as the IPv4-mapped
  IPv6 form of it, `192.0.2.1:53` and `[::ffff:192.0.2.1]:53`. The check that every resolver is
  listed once compared the addresses as written, so the two spellings passed as two resolvers, and
  one resolver could give both answers the CNAME lookup needs. A configuration that lists a resolver
  in both forms has to drop one of them.
- Inspector: a question that has no answer when half of `InspectorConfig::query_timeout` has passed
  is sent once more, without EDNS, and an answer to either datagram is taken. Before, a question was
  one UDP datagram: a datagram lost on the way, or a server (or a firewall in front of it) that
  drops queries with EDNS without answering, cost the whole `query_timeout` and was reported as
  `Answer::Timeout`. `Inspector::wait` asked again in its next round; `observe`, `query_server`,
  `query_recursive`, the discovery of name servers and the CNAME lookup did not. The question as a
  whole is bounded by `query_timeout` as before and is still at most three network exchanges: a
  `FORMERR` answer to the first datagram sends the second one at once, as before, and then none
  follows at half time. What an application or the operator of a name server can observe: a server
  that takes longer than half of `query_timeout` to answer receives the question twice; the second
  datagram, also the one after `FORMERR`, leaves from the same socket as the first, with an ID of
  its own, where the repeat after `FORMERR` used a new socket; and a truncated answer to the
  datagram without EDNS, which is cut at 512 octets, is fetched over TCP with that query.
- Inspector: the CNAME lookup (`CnameLookup` for `Inspector`, used by `dns01::follow_cname`) asks
  every configured resolver at the same time instead of one after another, and returns as soon as
  the resolvers that decide have answered. One lookup takes at most one `query_timeout`; before,
  every resolver that did not answer ahead of the two agreeing ones added a `query_timeout`, up to
  16 of them for each link of a chain. The answers are counted in the order of
  `InspectorConfig::resolvers`, whatever order they arrive in, so the first two resolvers in that
  order that give an answer decide, and two different answers among them are an error, as before.
  What an application can observe: every resolver receives one question per lookup, where the
  resolvers behind the two that agreed received none.
- Inspector: a resolver that answers a question with a referral (an answer without the AA flag whose
  answer section is empty and whose authority section holds NS records and no SOA) did not recurse,
  and its answer is `Answer::Failed`. Before, it was read by its content, as `Answer::NoData` (or
  `Answer::NxDomain` with that response code): name-server discovery took it for an answer that the
  NS name has no address, listed that name server as not asked (`NotAsked::NoAddress`) and cached
  the result without asking the next resolver, and the CNAME lookup counted it as a vote for "no
  CNAME". Now discovery asks the next resolver, the lookup passes the resolver over, and
  `query_recursive` reports `Answer::Failed` for it.
- Inspector: an answer to the CNAME question that arrives and cannot be read ends the lookup
  (`CnameLookup` for `Inspector`) with an error that names the resolver,
  `<address> returned an answer that could not be read`, when that resolver is counted; the
  resolvers that agree do not outvote it. Such an answer is a message from the resolver that does
  not decode, a UDP answer over 4096 octets, or a CNAME record of the asked name whose data is
  malformed. Before, the resolver was passed over like one that did not answer, and two others that
  agreed gave the result: one resolver that answered nonsense, which can be a sign of tampering,
  went unnoticed in a lookup that decides where a challenge is published. A lookup that succeeded
  over such a resolver now fails until the resolver answers properly or is taken out of
  `InspectorConfig::resolvers`. Passed over as before: a resolver that does not answer in time or
  cannot be reached, one that answers with a response code other than `NOERROR` and `NXDOMAIN`, and
  one whose answer over TCP is truncated or belongs to another question. An answer with two
  different CNAME targets ends the lookup as before. What `Inspector::observe`, `wait`,
  `query_server` and `query_recursive` report is unchanged (`Answer::Failed`).
- Every variant of `Error` that a call can return has a new field, `maybe_applied: bool`;
  `Error::NotCompiled` has none. The variants are `#[non_exhaustive]`, as they were in 0.2, so a
  pattern that names one already ends in `..` and keeps compiling. The constructors
  `Error::transient` and `Error::protocol` build the error with the field set to `true`, "unknown",
  which claims nothing, and the other constructors with `false`; an implementation of `Provider`
  outside the crate (a test double, for example) that wants its transient error to say "certainly
  not applied" adds `.with_maybe_applied(false)`.
- `TargetName::from_wire` says what is wrong with a wire-format name. Data that ends inside the name
  is `NameError::Truncated`, a compression pointer or a reserved label type is
  `NameError::BadLabelType`, and octets after the root label are `NameError::TrailingData`; the
  three variants are new. Before, all three were `NameError::BadLabelLength`, whose text describes a
  label that is empty or longer than 63 octets. An application that matches `BadLabelLength` on the
  result of `from_wire` has to match the new variants instead; `NameError` is `#[non_exhaustive]`,
  so a `match` on it keeps compiling. Names parsed from text report the same errors as before.
- `RecordData::parse` and `RecordData::parse_relative` refuse text in which a closing quote is
  directly followed by another character: `RecordError::Syntax`, "no whitespace after the closing
  quote at offset N". Before, the quote ended the field and the text behind it was read as the next
  field: `"a""b"` was the TXT value `ab`, and `1 . alpn="h2"port=443` was SVCB or HTTPS data with
  two parameters. Both are now refused. Text of this shape that was refused for another reason
  (`"a"b` for TXT, `0 issue "ca.example.net"x` for CAA) is refused with the new text. An application
  that builds such text writes a space between the fields; text the crate produced always has one,
  so a stored `RrSet` deserializes as before. The rule is for text an application passes in. It does
  not change how a client reads a provider's answer: a TXT record that a provider returns as quoted
  strings with nothing between them is read as the strings joined, and SVCB or HTTPS parameters that
  run into each other as several parameters, by `list_rrsets`, `get_rrset` and the TXT value
  operations, exactly as in 0.2.3. Yandex Cloud took such TXT text for data whose meaning is not
  established in 0.2.3 and still does; Route 53 did in `list_rrsets` and `get_rrset` and now reads
  it joined there too ("Fixed").
- `RecordData::from_wire` refuses SVCB and HTTPS data whose `mandatory` parameter lists its keys out
  of strictly increasing order or lists one twice (RFC 9460 section 8; section 2.2 calls such a
  record malformed): `RecordError::Syntax`, "the keys of the mandatory parameter are not in strictly
  increasing order". Before, the list was accepted and sorted. The generic text form
  `\# <length> <hex>` of such data is refused by `RecordData::parse` in the same way. The inspector
  reports an answer that holds such a record as `Answer::Failed` for that server, and the RFC 2136
  client lists the record as non-canonical data in the generic form; both are what they do with any
  RDATA they cannot read. Text and typed input are unchanged: `mandatory=port,alpn` and
  `SvcParam::Mandatory(vec![3, 1])` list the keys in any order and are sorted.
- `RecordData::parse` and `RecordData::parse_relative` read the value of an SVCB or HTTPS parameter
  written in the generic form `key<number>` as the parameter's wire-form octets for every key
  number, as RFC 9460 section 2.1 requires, and decode it like the same octets given as
  `SvcParam::Other`. Before, a key RFC 9460 names (0 to 6) given by number had its value read in
  that key's presentation syntax: `key3=443` was `port=443`, and `key1=\002h2`, the generic spelling
  of `alpn=h2`, was an `alpn` identifier of three octets that never equaled the record the inspector
  read. Now `key3=\001\187` is `port=443`, `key1=\002h2` is `alpn="h2"`, and `key3=443` is refused
  with `RecordError::Syntax`. An application that writes a defined key by number writes its name
  instead (`port=443`) or the wire-form octets. Text the crate produced always names a defined key,
  so a stored `RrSet` deserializes as before.
- `Caa::to_data` accepts a tag with upper-case letters and writes it in lower case, as
  `RecordData::parse` and `RecordData::from_wire` do (RFC 8659 section 4.1: "Matching of tags is
  case insensitive"). Before, it failed with `RecordError::Syntax` for such a tag. Two `Caa` values
  are now equal when their tags differ only in the case of ASCII letters, so
  `Caa::from_data(&caa.to_data()?)?` equals `caa` and has the tag in lower case; code that compares
  two `Caa` values to tell `Issue` from `issue` compares their `tag` fields instead. Gcore,
  EdgeCenter and Azure DNS, whose APIs return the tag as a field of its own, read a CAA record whose
  tag has upper-case letters as canonical data with the tag in lower case, as Cloudflare and
  DigitalOcean already did; before, such a record was non-canonical data.
- Selectel v2, Gcore, EdgeCenter: a `set_rrset` without a TTL of a name whose records of the type
  are all disabled writes the set with the client's `ttl` setting, the disabled records it keeps or
  enables included. Such a set has no published record: it is new, and the call reports
  `SetOutcome::Created`, as before. Before, it was written with the TTL of the disabled records, so
  the TTL of the new set depended on records `get_rrset` does not show. A set with a published
  record keeps its TTL, as before.
- OVHcloud: a `set_rrset` of more than 1000 records is refused with `Error::InvalidInput` before any
  request, and an `add_txt_value` to a name whose TXT records the read finds to be 1000 already is
  refused with `Error::InvalidInput` before it writes. A read of more than 1000 records fails with
  `Error::Protocol`, so before, such a write succeeded and left a set that no later read,
  replacement or deletion of the crate could handle. 1000 is the client's own bound on a read, not a
  documented limit of the provider. At the apex and for a name with a backslash, where a read counts
  every record of the type in the zone, the bound does not cover the zone's other names.
- `SkippedRrset::type_name` (and `SkippedRrset::new`): every character outside printable ASCII (0x21
  to 0x7E) is replaced with U+FFFD before the name is cut to 32 characters. Before, control
  characters were removed and everything else was kept, so a type name in a provider's answer could
  carry bidirectional formatting, zero-width and whitespace characters into an application's log or
  user interface.
- Several zones of one name: every client that finds a zone by its name answers `Error::Config` when
  the credentials see more than one zone of that name and the client's rule does not decide between
  them, and no client picks one. The text names the situation and, where there is one, the setting
  that selects a zone. `check` reports such a zone as not found with the same text, and `list_zones`
  lists the name once. What changes for an application:
  - Cloud.ru: two zones of the project with one name were `Error::Protocol`, and `check` failed with
    that error; now operations fail with `Error::Config` and `check` succeeds with the zone reported
    as not found. A zone that the listing repeats under one identifier is one zone; before, it was
    counted as two.
  - nic.ru: a zone listed under more than one DNS-master service was `Error::Rejected`; now
    `Error::Config`. A zone that the listing repeats under one service is one zone; before, it was
    counted as two.
  - Yandex Cloud and Google Cloud DNS: several public zones of one name were `Error::Config`
    already. A zone that the listing repeats under one identifier is one zone; before, it was
    counted as two, and `list_zones` cached no identifier for it.
  - Selectel v2: of several zones with the name, the one of the configured project is still used.
    When the project holds more than one, or the API lists several and none of them is the
    project's, the client used the first one listed; now every operation on the name is
    `Error::Config`. `list_zones` caches an identifier only where an operation's lookup finds one,
    by the same rule: not for a name that several zones of the project carry, nor for one that a
    zone stating no project shares with a zone of another project. A zone that the listing repeats
    under one identifier is one zone.
  - Cloudflare: of several zones with the name, the active one is still used. When the token's
    listing holds more than one active zone of the name, the client used the first one listed; now
    every operation on the name is `Error::Config`, and a token granted on one of the zones only
    resolves it. `list_zones` no longer caches an identifier for such a name.
  - VK Cloud, Yandex Cloud, Route 53 and Google Cloud DNS already answered `Error::Config` and are
    unchanged.

  An application that handled `ErrorKind::Protocol` or `ErrorKind::Rejected` for this case handles
  `ErrorKind::Config` instead.

- Clients that exchange their credentials for a token (Selectel v2, VK Cloud, Yandex Cloud,
  Cloud.ru, nic.ru, Google Cloud DNS, Azure DNS): a token is kept for at least 30 seconds, whatever
  lifetime the provider's answer states for it. Before, a token whose stated lifetime was zero or a
  few seconds was fetched again by every call or every few calls, one caller at a time; that happens
  when the host clock runs ahead of the provider's by about the lifetime of a token, which makes the
  stated expiry look past or close. The `WARN` event for an implausibly short lifetime is unchanged.
  A token that the provider refuses is discarded at once, as before, so a token that really expired
  within those 30 seconds costs one refused request.
- Yandex Cloud and Google Cloud DNS: the JWT the client signs to obtain a token is valid for 55
  minutes, where it was valid for the hour both services document as the maximum. Its `iat` is the
  host's clock, so on a host whose clock ran ahead of the service's its `exp` lay more than an hour
  after the service's time; the five minutes leave room for that. Nothing else changes: a JWT is
  signed for every exchange, and the token obtained keeps the lifetime the service states.
- Clients that exchange their credentials for a token (Selectel v2, VK Cloud, Yandex Cloud,
  Cloud.ru, nic.ru, Google Cloud DNS, Azure DNS): `check` no longer discards the token the client
  has cached when its own exchange fails for a reason other than a refusal of the credentials, or
  when the check is canceled. `check` returns the same error as before, and operations on the same
  client keep using the cached token until it is due for renewal; before, they had to obtain a new
  one, and failed while the identity service could not be reached. A refusal of the credentials
  (`Error::Auth` or `Error::Forbidden`) discards the cached token as before.
- Listings read page by page: a listing that does not end is cut short in two more ways, by
  `Error::Protocol` in both. A next cursor (page number, offset or token) that repeats any earlier
  cursor of the same listing is refused as soon as it is seen. Before, only a cursor equal to the
  current one was refused, and a provider answering with a circle of two or more cursors was
  followed for 1000 pages, with every repeated entry held in memory, before the listing failed with
  the page limit. And one listing reads at most 64 MiB of answers over all its pages ("the listing
  is larger than 64 MiB, the limit of the client"). Before, only the number of pages was bounded, at
  1000 answers of up to 4 MiB each, so a provider that kept naming a new next page could make a
  client read and hold about 4 GiB. Both hold for every listing of every client, Route 53's three
  included (its hosted zones, the zones of one name, the rrsets of a zone). No listing of a real
  zone is near either limit.
- HTTP clients: `Retry-After` on a `503` answer is honored. A request the transport repeats by
  itself (a read, a delete by identifier, a conditional write) waits for the stated time before the
  next attempt when that is longer than the back-off and at most 30 seconds; before, the header was
  read on rate-limit answers only, and a `503` was repeated after about half a second and one second
  whatever it stated. A `503` that asks for more than 30 seconds is no longer repeated: the result
  is `Error::Transient` after the first attempt.
- HTTP clients: an answer whose body is over the 4 MiB limit keeps the meaning of its status where
  the status says enough. An oversized 5xx answer is `Error::Transient`, and an oversized `429` is
  `Error::RateLimited` with the wait its headers state; both are repeated by the transport like any
  other 5xx or `429`. Before, both were `Error::Protocol`, which is not retryable. Every other
  oversized answer is `Error::Protocol` as before.
- Hetzner, Route 53, Google Cloud DNS, Yandex Cloud and Cloud.ru, whose writes complete through an
  operation the client polls: a poll that fails with a rate-limit answer, or with no answer or a 5xx
  answer, no longer ends the operation while polls remain. The client waits for the polling
  interval, or for the time the answer states when that is longer and at most 30 seconds (a
  rate-limit answer, or a `503` with `Retry-After` to the status request; a wait that a token
  endpoint states to a poll that obtains a new token is not counted), and polls again; before, the
  operation ended with `Error::Transient` although the provider had accepted the write, which under
  throttling of the status request (Route 53's `GetChange`) made an application repeat writes that
  had succeeded. The failed poll counts toward the maximum number of polls, and a poll is now one
  status request: the request is sent once, where the transport repeated a throttled or failed one
  up to twice inside a poll and waited up to 30 seconds each time. So one operation makes no more
  status requests than its maximum number of polls, fewer than before under throttling, and the time
  between two status requests is the client's wait alone, and the exchange for a new token when a
  poll of Google Cloud DNS, Yandex Cloud or Cloud.ru has to renew the client's token first (that
  exchange is repeated as before: up to three requests and two waits of up to 30 seconds); a poll
  refused in any other way, a rate-limit answer or a `503` that asks for more than 30 seconds, and
  the failure of the last poll are `Error::Transient` as before. The two answers that state a wait
  follow one rule: the client neither polls again sooner than the provider asked nor waits longer
  than 30 seconds for one poll. One wait can now be up to 30 seconds where the interval is shorter.
- Stored configuration (`AnyProvider::from_json` and the `from_json` of each client):
  - A settings or credentials text that is a JSON array is refused with `Error::Config`. Every error
    text said that each of the two has to be a JSON object, but an array was read as the object with
    its elements taken for the keys in the order the configuration type declares them, so
    `["token"]` was accepted as the credentials of a client with one secret. An application that
    stored such an array stores the object instead. The check reads the first character of the text
    and parses nothing, so the credentials are not copied on the way. The texts of the errors are
    the existing ones; for a settings text that holds any JSON value other than an object, the
    position in "the settings are not a valid settings object (line L, column C)" is now that of the
    value's first character. The same holds for a credential value that is itself JSON text: a
    registration of acme-dns (`registrations`, also each element of a list), and the key file of
    Yandex Cloud (`authorized_key`) or Google Cloud DNS (`service_account_key`) given as a string.
    An array there was read as the object's values in order; it is refused with the client's
    existing credentials error.
  - Azure DNS, Google Cloud DNS and OVHcloud name a required settings key that is missing, as the
    other clients with required keys do: "the settings lack the required key tenant_id" (also
    `client_id`, `subscription_id`, `resource_group`; `project_id`; `application_key`). Before,
    these three reported it as "the settings are not a valid settings object (line L, column C)".
- `rfc2136`: when the name in `server` resolves to several addresses, each connection attempt gets a
  share of `ContextOptions::connect_timeout`: the time left divided by the addresses not yet tried,
  so the last one gets all that remains. Before, the attempts had one bound together, and a first
  address that silently dropped the attempt (an IPv6 address without a route, for example) used up
  the whole timeout, so a reachable second address was never tried and every operation failed with
  `Error::Transient`. The first of `n` addresses now has `1/n` of the timeout where it had all of
  it: a server that needs longer than that to accept a connection needs a longer `connect_timeout`,
  or its IP address in `server`. A `server` given as an IP address is not affected. A
  `connect_timeout` that ends later than the clock can say (`Duration::MAX`, the usual spelling of
  "no timeout") is no bound, as before: the attempts are then limited by the operating system alone.
- OVHcloud: whether a record write ended without a certain outcome, so that the client's next
  operation in the zone refreshes once more (0.2.4), is decided by the rule of
  `Error::maybe_applied`: a write the transport reports as possibly applied whose last answer was
  not a success or a `404`, or whose operation was dropped while it was in flight. Such a write's
  operation, when it fails, says `maybe_applied`. A delete refused on its only attempt no longer
  costs that extra refresh; a create or a change answered with a redirect now does. A delete
  repeated after an attempt that may have reached the provider and then refused costs it, as in
  0.2.4.
- OVHcloud: the requests for the records of one read are made four at a time instead of one after
  another. The API lists identifiers only, so a read of N records is N + 1 requests; `list_rrsets`
  of a zone with a few hundred records, and every read at the apex, now take about a quarter of the
  round trips in a row, and hold the name lock that much shorter. Each request keeps its timeout and
  repeats, the first one that fails ends the read as before, and the limit of 1000 records per read
  is unchanged. A record answered `404` is read again only while a new listing still holds it, as
  before; the records answered `404` at the same time share that listing, where each made its own.
  An application that counted on at most one request to the API at a time per operation now sees up
  to four; the sources the client is built from state no rate limit of the API.
- VK Cloud, Yandex Cloud, Cloud.ru: `check` lists the zones once for all the zones it is given,
  where it listed them once for each zone; at Yandex Cloud a zone of `zone_ids` is still looked up
  by its ID, and the folder is listed only when a zone without one is given. A `check` of 50 zones
  in a folder or project of several hundred zones made 50 complete listings, page by page; it now
  makes one. What each zone is reported as is unchanged.
- acme-dns: the `WARN` event of a send that displaces the oldest value this process sent for the
  name has the target `zonewright::acme_dns`. Before, it had no explicit target, so its target was
  the path of a private module (`zonewright::providers::acme_dns::client`); a subscriber that
  filters on that path has to name the new target. The crate documentation now lists the targets of
  the `WARN` events.
- `zonewright-mock`: dropping `dns::DnsMock`, `rfc2136::Rfc2136Mock`, `proxy::ProxyServer` or
  `socks::SocksServer` closes the connections the server has open and ends what it was doing for
  them. Before, only the listening sockets were closed: an accepted TCP connection was served until
  its client closed it, so a tunnel through a dropped proxy kept relaying, a dropped DNS or RFC 2136
  mock went on answering queries and applying updates on its open connections, and an answer or an
  update that a fault was delaying was still sent or applied after the drop. Now a client sees its
  connection closed as soon as the mock is dropped, a UDP answer that is waiting out a delay is not
  sent, and a delayed update is not applied. A test that drops one of these servers while a client
  still uses a connection through it keeps the handle for as long as the connection is needed. The
  HTTP mocks are unchanged: a `MockServer` closes a connection once its current request is done.
- Documentation: the rustdoc now states what an application had to take from the design document.
  `Provider::set_rrset` and `delete_rrset`: where `Capabilities::atomic_rrset_write` is false a
  write is several requests, an error or a dropped future can leave a mixture of old and new values,
  and a repeat converges. `SetOutcome` and `DeleteOutcome`: an rrset exists when it has at least one
  enabled record. `SkippedRrset::name` is the zone's name for `SkipReason::UnsupportedName`.
  `ContextOptions` has an example of setting options, and its timeouts say that they have no upper
  bound. The polling intervals of Hetzner, Route 53, Google Cloud DNS, Yandex Cloud and Cloud.ru
  state what bounds the wait for one provider-side operation: 60 or 120 polls, and between two of
  them the interval or, after a poll whose answer states a wait, that time up to 30 seconds. That is
  one to two minutes at the default intervals, and up to 29.5 or 59.5 minutes when every poll is
  told to wait. The RFC 2136 client states the longest duration of one `list_rrsets` (about 30
  minutes with the default timeouts). Inspector: `Inspector::wait` keeps the name-server list it
  started with, a list is reused for `InspectorConfig::ns_cache_ttl`, and
  `WaitOptions::ignore_unaskable_name_servers` says what that means for a server a resolver reported
  without an address.
- Documentation: the README, `AnyProvider` and `AnyProvider::from_json` say to build one client per
  stored account and keep it. The zone identifiers a client looked up, its access token, the spacing
  of its requests and OVHcloud's record of writes not yet published live in the client, and a new
  client starts without them. `min_request_interval_ms` of Beget, EdgeCenter, nic.ru and reg.ru says
  that it spaces the requests of one client only.
- Documentation: `PROVIDERS.md` and the rustdoc of the clients state limits the clients already had.
  The TTL ranges of Beget, nic.ru, Timeweb Cloud and Yandex 360, and the upper bound of
  DigitalOcean's, are the clients' own, since the providers document none. nic.ru: commit and
  rollback cover the whole zone, changes staged by another writer included. Timeweb Cloud: a TTL
  change sends the record's type, value and TTL only. Yandex 360: a record created in a set whose
  listing states no TTL gets the configured `ttl`. DigitalOcean: `check` needs the `account:read`
  scope. Porkbun: a zone is read whole and has to fit the 4 MiB response limit. For DNSimple,
  Cloud.ru, Timeweb Cloud and Azure DNS, `PROVIDERS.md` says what a read costs in requests (all
  records of the type, all records of the zone and twice before a write, one listing per subdomain,
  a second request when no record set is found). `BegetConfig` no longer says that the login is kept
  out of everything printed: the client's `Debug` and the error texts leave it out, the settings
  struct shows it. The README says that a very short credential value, or login where a client
  registers one, also removes matching fragments of unrelated error text.

### Fixed

- Error details: a credential that a provider's answer quoted in an encoding the scrubber detects
  only by decoding (lowercase percent-hex, character references, additional JSON escapes) was not
  detected, and appeared in the `Detail` of the error, when the text in front of it held enough
  control, line-separator or bidirectional formatting characters of two or three bytes: the check
  did not reach as far into the answer as the text a `Detail` is made from. It now covers all of
  that text, and the text behind it in which an encoding that begins there ends. More messages are
  replaced by the "withheld" text as a result: a credential in such an encoding anywhere in the part
  that is checked withholds the message.
- Error details: a credential that contains a space appeared in the `Detail` of an error when a
  provider's answer quoted it with a control, line-separator or bidirectional formatting character
  in the place of that space (a line break in a wrapped message, for example). No spelling of the
  credential matched the text, and the cleaning step then turned the character into the space the
  credential has. A credential that the cleaned text spells is now found, and the message is
  replaced by the "withheld" text.
- Error details: a credential whose encoding began in the part of a provider's answer that the
  `Detail` shows and ended behind the first 64 KiB of the answer was not detected, and the beginning
  of the encoding stood at the end of the `Detail`. That takes an answer longer than 64 KiB and an
  encoding the scrubber detects only by decoding: a credential of 21 KiB in lowercase percent-hex,
  or a shorter one, down to 38 bytes, in escapes nested two or three deep. Such an answer is now
  recognized by the beginning of the credential at the end of the part that is checked, and the
  message is replaced by the "withheld" text. The limit that the documentation stated for this case
  is gone. A message is withheld by this rule without quoting a credential only when the first 64
  KiB of an answer end in 35 or more bytes with which a credential of the client begins.
- Error details: with two credentials of which one is part of the other (a login inside a password,
  an account identifier at the beginning of a key), part of the longer one appeared in the `Detail`
  of an error when a provider's answer quoted it in an encoding the scrubber detects only by
  decoding. The shorter one was replaced inside the encoding, the decoding then no longer found the
  longer one, and what stood on both sides of the marker was shown: with the credentials `acct-42`
  and `acct-42/Zk9+secretpart==`, the answer `bad key acct-42%2fZk9%2bsecretpart%3d%3d` gave
  `bad key [redacted]%2fZk9%2bsecretpart%3d%3d`. The same happened to a longer credential quoted
  with a line break in the place of a space. Such an answer is now checked once more for each
  credential that has another one inside it, with the other one left standing, and the message is
  replaced by the "withheld" text. A credential quoted as it is, or in a spelling that is replaced
  in place, is replaced in place as before, and the additional check is never made for a client none
  of whose credentials is part of another. For this check every credential and every token is now
  searched for in the same set of spellings: a client registers a credential once, and the spellings
  of its form-encoded and percent-encoded value (the value encoded twice) belong to it, where they
  were registered as credentials of their own and a token obtained at run time had none. The same
  holds for the password of a SOCKS5 proxy, whose percent-encoded form in the proxy URL was
  registered by itself. An answer that quotes the longer credential encoded twice, or a token that
  holds a credential, is therefore covered as well, and a token quoted encoded twice in the spelling
  of the crate's own encoders is replaced in place, where the whole message was withheld. Not
  covered: two credentials that overlap in an answer without one being part of the other, a
  credential that matches inside the escapes of an encoding of another (a credential `2f` inside
  `%2f`), and Route 53, whose answers are searched before they are parsed.
- Error details: a credential with a space in it appeared in the `Detail` of an error, one character
  escaped, when a provider's answer quoted it with a line break or another control or formatting
  character in the place of the space and with another character escaped: with the credential
  `pass word/x9`, an answer that held `pass`, a line break and `word%2fx9` gave `pass word%2fx9`.
  The check that decodes the answer read it before the line break became a space, and the check for
  what that replacement spells read it before decoding. Each decoded form of the answer is now also
  searched with these characters replaced by spaces, and the message is replaced by the "withheld"
  text.
- Error details: making the `Detail` of an error from an answer that holds very many `&` characters
  without a `;` behind them took time that grew with the square of the part that is checked, seconds
  of processor time for an answer of 64 KiB made of `&`, spent inside the failing call. The check
  for a credential quoted in character references looked for the end of a reference as far as the
  text goes; it now reads the 11 bytes behind the `&` in which a reference ends. No result changes.
- `rfc2136`: `list_rrsets` of a zone with very many records that have a domain name inside (NS,
  CNAME, SOA, MX, SRV and the like) could take several times the bound on the records one attempt
  holds (four times `max_transfer_mib`, 256 MiB by default) in memory before it reached that bound:
  each such record kept up to 255 unused octets next to its data, and the bound counts the data. A
  record is now held at its exact size.
- `TargetName::parse` and `TargetName::from_relative`: a label that has both a literal non-ASCII
  character and an escape is refused with `NameError::BadEscape`. Before, the octets of the escapes
  went through the IDNA conversion together with the rest of the label, so an escaped dot split the
  label in two (`é\.x.example.org.` was read as `xn--9ca.x.example.org.`), and any other escaped
  octet was mapped or rejected by IDNA. A label with only escapes, or with only non-ASCII
  characters, is read as before.
- Yandex Cloud, Google Cloud DNS and reg.ru: the private key of the service account, and at reg.ru
  the key of the TLS client certificate, was left in freed memory as base64 text after the client
  was built. The PEM reader of `rustls-pki-types` that read it collects the text in buffers it does
  not wipe. The crate now reads the PEM armor itself and holds the text and the decoded key only in
  buffers that are wiped. The same key files are read as before; a section of another label in front
  of the key (a certificate) is now skipped without decoding it, where a body there that was not
  base64 refused the key file. Not covered: the copy `serde_json` makes while it unescapes the
  `private_key` string of the key file.
- HTTP clients behind a `socks5h://` proxy: an endpoint whose host name is longer than the SOCKS5
  handshake has room for is refused with `Error::Config` when the client is built, naming the
  setting and the rule (not the room left with this proxy's credentials, which would give away the
  length of the password). Before, every request to it failed with `Error::Transient`, was repeated
  when idempotent, and the error did not say why. The handshake holds the credentials and the host
  name in one 262-byte buffer of `hyper-util`, so the host name can be at most 249 bytes less the
  username and password together (121 bytes with the 128 bytes of credentials the crate accepts), or
  252 bytes without credentials. A `socks5://` proxy is sent an address and is not affected, and
  neither is an excluded host. An application that sets such an endpoint shortens its host name or
  excludes it from the proxy.
- VK Cloud, Cloudflare, Hetzner: `add_txt_value` and `remove_txt_value` send their write to the zone
  identifier their read was made under. Before, the write took the identifier from the client's
  cache again; when another operation of the same client had looked the zone up again between the
  read and the write, which happens when a zone is deleted and created again, an add created its
  value in a zone the operation had not read, and at Hetzner, whose removal names the value, a
  removal took it out of that zone. The write now names the identifier that was read. If the
  provider answers such a write with 404, it is reported as `Error::Conflict` and the repeat reads
  the new zone; any other refusal is returned as it is. What the providers document for that answer
  differs: VK Cloud's OpenAPI lists a 404 for the delete and none for the create (400, 401 and 409);
  Cloudflare's schema names only the class `4XX` for both calls; Hetzner's reference has 404
  `not_found` ("Entity not found") in its general table of error codes and names no status of its
  own for a missing zone under the two actions. The record-level operations already worked this way.
- Yandex Cloud, Google Cloud DNS, Route 53, Cloud.ru, Selectel v2, Cloudflare: `list_zones` drops an
  identifier it had cached for a name it can no longer resolve to one usable zone: a name that
  several zones carry now, and at Cloud.ru a zone that is now read-only, at Selectel v2 one that is
  now disabled, at Cloudflare one that is no longer active. Before, the listing left such an entry
  in the cache, and the operations after it went on writing to the zone it named; now they look the
  name up and fail with `Error::Config` or `Error::Rejected` before any write. Route 53's
  `list_zones` counts a zone its listing repeats as one zone and caches its identifier; before, it
  counted it as two and cached nothing. At Yandex Cloud and Google Cloud DNS a name with an entry in
  `zone_ids` or `managed_zones` that the lookup refuses (the entry names a zone of another name, a
  private one or none) is no longer listed and cached from the folder's or project's own public zone
  of that name; before, the operations after `list_zones` wrote to that zone although the
  configuration names another.
- Hetzner: `list_zones` caches the identifier of a name only when its listing holds the name under
  one identifier, and drops one cached before otherwise, also that of a zone the listing no longer
  holds (deleted, or no longer in primary mode). The API addresses a zone by its name, which is
  taken to mean that a project holds one zone of a name, but no source states it; before, a second
  zone of the name would have replaced the cached identifier with whichever was listed last, and the
  operations after it would have read and written that zone instead of the one a lookup by name
  finds.
- Cloudflare: a create answered with a 2xx status and an envelope that says `success: false` is
  followed by the same new read as a create refused with a 4xx status, in `add_txt_value` and in the
  record-level operations: when the value is there now, created by another writer after the
  operation's read, the result is a retryable `Error::Conflict`. Before, such an answer was returned
  as `Error::Rejected`, which an application does not repeat.
- Timeweb Cloud: a `set_rrset` or `delete_rrset` whose plan would update or delete a record the
  listing states without an identifier, or write back a record whose value or MX priority it does
  not state, is refused with `Error::Protocol` before its first request. Before, the creates that
  come first in a plan were sent and the step that could not be written failed afterwards, so a
  replaced set was left with its old and its new values and the error said `maybe_applied`.
- `rfc2136`: a `set_rrset` that replaces an existing rrset of a type other than CNAME carries the
  update prerequisite "no CNAME RRset" (RFC 2136 section 2.4.3), as a create already did. Before, at
  a name that also held a CNAME, a server applied the deletion of the old rrset, ignored the new
  records next to the CNAME (section 3.4.2.2) and answered `NOERROR`: the call reported
  `SetOutcome::Replaced` and the name was left without the rrset. Now the server refuses the update
  as a whole and the call answers `Error::Rejected` with the code `YXRRSET`; when the read already
  shows the CNAME, the client refuses before the update.
- Route 53: `list_rrsets` and `get_rrset` on the one hand and `add_txt_value` and `remove_txt_value`
  on the other read a TXT record by one rule. Before, they disagreed on two documented spellings: a
  value written with an octal escape (`"\141"`) was read as a value by the record operations and
  taken for a foreign value by the TXT value operations, so `remove_txt_value` of the value
  `get_rrset` showed answered `NotPresent`; and quoted strings with nothing between them (`"a""b"`)
  were non-canonical data for the record operations and the value `ab` for the TXT value operations.
  Both now read octal escapes and join such strings. Unquoted text with whitespace or a backslash is
  read by neither: non-canonical data at record level, a foreign value the TXT value operations
  leave as it is, where those read it as the text itself.
- Selectel v2: a write without a requested TTL to an rrset whose stated TTL is above 2147483647
  sends that TTL back, as for any other existing rrset. Before, such a TTL, which the record model
  cannot hold, was replaced with the client's `ttl` setting.
- DigitalOcean: a TXT value added to a name whose TXT records the listing reports without a TTL is
  created with the client's `ttl` setting, as a record that `set_rrset` adds to such a set is.
  Before, that create carried no TTL, and the record got whatever the provider applies to a record
  created without one.
- Porkbun: the text of the `Error::InvalidInput` that refuses a replacement changing only the
  priority of an MX or SRV value had two runs of 14 spaces in it. Its words are now one space apart.
- `zonewright-mock`: a predicate given to `Fault::when` that panics no longer leaves the fault queue
  unusable. Before, every later request to the mock and every later call on its `Faults` handle
  panicked over the poisoned lock, which hid the first panic. The queue holds what it held before
  the request.
- `zonewright-mock`: a panic in the code a provider mock, the echo server or any other `MockServer`
  runs for a request (a route handler, the hook of a fault given to `Fault::run`, the predicate
  given to `Fault::when`) is answered `500` with a plain-text body that begins
  `zonewright-mock: a mock handler panicked`, and the entry of the request log gets the status
  `500`. Before, the panic closed the connection without an answer and left the logged status empty,
  which is exactly what the fault `Fault::drop_connection` produces, so a client test that expected
  a dropped connection, or any transient failure, passed over a broken mock. The connection stays
  open and the server goes on; the panic message is printed as before. A test that relied on a
  panicking hook or handler to drop the connection uses `Fault::drop_connection` instead, which is
  unchanged: nothing is sent, and the logged status stays empty.
- `zonewright-mock`: a panic of the mock's own code while `rfc2136::Rfc2136Mock` handles a request,
  or while `dns::DnsMock` decides how to answer a query, is answered `SERVFAIL` (RCODE 2) for that
  request. Before, the panic ended the task: the connection was closed without an answer, and a
  datagram got none, which is what `rfc2136::Fault::close` and `drop_reply` and `dns::Action::Drop`
  produce on purpose. The RFC 2136 mock answers with the request's ID, opcode and question, signs
  the answer when the request names a key it knows, and shows the request with the RCODE `SERVFAIL`
  in `Control::calls`; a request that cannot be read again after the panic gets no answer. The DNS
  mock answers with the query's ID and, when the query can be read, its question; its log holds
  queries only. In both the connection stays open, the server goes on and the panic message is
  printed as before. Neither mock runs code a test supplies, so only a defect of the mock itself
  panics there. `proxy::ProxyServer` and `socks::SocksServer` do not catch a panic: the connection
  is closed, as before.
- `zonewright-mock`: `dns::DnsMock`, `proxy::ProxyServer`, `socks::SocksServer` and the TCP side of
  the RFC 2136 mock wait 10 ms after a failed accept, and `dns::DnsMock` after a failed UDP receive,
  before they try again, as the HTTP mocks do. Before, an error that stayed, such as a full
  descriptor table, made the loop spin.
- `zonewright-mock`: the Route 53 mock refuses an `UPSERT` of a CNAME at the zone apex with
  `InvalidChangeBatch`, as it refuses a `CREATE` of one. Before, such an `UPSERT` was accepted when
  the apex held no other record set.
- `zonewright-mock`: the Selectel v2 mock applies a `PATCH` in one step. Before, an rrset that
  another request deleted between the mock's check and its write was answered `204` for an update
  that was not applied, and one that another request changed was checked against its earlier
  records.
- `zonewright-mock`: the RFC 2136 mock answers a query by the most specific zone it serves, and
  answers a referral from the highest zone cut (the first NS RRset met walking down from the apex,
  RFC 1034 section 4.3.2 step 3b) inside that zone. Before, with nested zones served, the first
  seeded zone answered: the apex NS RRset of the inner zone was taken for a cut and a negative
  answer carried the outer zone's SOA; and of nested cuts the one added first answered, not the
  highest.
- `zonewright-mock`: `rfc2136::Fault::times(0)` applies to no request. Before, it applied to one.
- `zonewright-mock`: the RFC 2136 mock handles each UDP datagram in a task of its own, so a request
  held by `Fault::delay` no longer holds the datagrams after it. The rustdoc of the module and of
  `Fault` now says that a message that does not parse is not answered and is not recorded, and which
  faults a request with a missing or rejected TSIG does not take.
- `zonewright-mock`: the deSEC mock refuses a list of records whose compact JSON encoding is longer
  than 64,000 characters, with `400`, as it refuses more than 4091 records. Before, it took any
  length.
- `zonewright-mock`: the DigitalOcean mock refuses a delete of an SOA record with `422`. Before, it
  deleted it and answered `204`.
- `zonewright-mock`: the Cloudflare mock compares the `name` of a zone listing exactly, and the
  `name` of a record listing after lowercasing only. Before, it also trimmed white space and a
  trailing dot, so a name sent with a trailing dot was found.
- `zonewright-mock`: the Yandex Cloud mock refuses a `filter` in the zone listing with `400`, as it
  does in the record set listing. Before, the listing ignored it.
- `zonewright-mock`: the Porkbun mock refuses the members of the `/domain/listAll` request it does
  not apply (`includeLabels`, `nameContains` and the other filters and sort members) with
  `INVALID_INPUT`. Before, it ignored them and listed every domain.

## 0.2.4 - 2026-11-17

Compatible with 0.2.3.

### Added

- `zonewright-mock`: `ovh::Control::hold_writes` and `ovh::Control::hold_refreshes` hold record
  writes or refreshes until the returned `ovh::Hold` is released, to force the order of concurrent
  requests in tests.

### Changed

- `rfc2136`: the `DEBUG` event of each DNS exchange and of each zone transfer attempt carries the
  field `attempt`, as the HTTP event does.
- `zonewright-mock`: the default data of five mocks names hosts under `.test` instead of the
  providers' real hosts. A test that asserts a mock's default name servers sees the new names. deSEC
  `Seed::standard()` name servers: `ns1.desec.test.`, `ns2.desec.test.` (were `ns1.desec.io.`,
  `ns2.desec.org.`). DNSimple zone defaults: `ns1` to `ns4.dnsimple-edge.test` and the SOA
  `ns1.dnsimple-edge.test admin.dnsimple.test` (were under `dnsimple-edge.com`, `.net`, `.io`,
  `.org` and `admin.dnsimple.com`). DigitalOcean zone defaults: `ns1` to `ns3.digitalocean.test`
  (were `.com`). Porkbun default name servers: `maceio`, `curitiba`, `salvador` and
  `fortaleza.ns.porkbun.test` (were `.com`). OVHcloud zone `nameServers`: `dns10.ovh.test`,
  `ns10.ovh.test` (were `.net`).

### Fixed

- `ovh`: a zone refresh sent while another record write of the same client was in flight counted
  that write as published. When that write's operation was then dropped, or its own refresh failed,
  the record stayed stored but not published and no refresh was owed, until the next write in the
  zone. A refresh now covers only the writes that had ended when it was sent. A record write that
  ended without a certain outcome (no answer, a 5xx, a delete that the transport may have repeated
  and that did not end in a success or a 404, or its operation dropped while it was in flight) is
  now refreshed once more by the client's next operation in the zone, since the provider may still
  apply it after the operation's own refresh.
- `dnsimple`: `list_zones` answers `Protocol` when the provider lists a zone without a name, where
  it left that zone out before.

## 0.2.3 - 2026-11-16

Compatible with 0.2.2. Nine provider clients are added; none of them is verified against the live
API yet.

### Added

- Gcore (`gcore`) and EdgeCenter (`edgecenter`) clients: TXT value and record-level operations over
  the DNS API v2 that the two providers share, with the mocks `GcoreMock` and `EdgeCenterMock`. Not
  verified against the live APIs.
- deSEC (`desec`) client: TXT value operations on any value and record-level operations for A, AAAA,
  CAA, CNAME, DNAME, HTTPS, MX, NS, PTR, SRV, SSHFP, SVCB, TLSA and TXT, with the mock `DesecMock`.
  Not verified against the live API.
- DNSimple (`dnsimple`) client: TXT value and record-level operations over the DNSimple API v2, with
  the mock `DnsimpleMock`. The wait of an exceeded quota (`retry_after` of `Error::RateLimited`) is
  read from the API's `X-RateLimit-Reset` header. Not verified against the live API.
- Gandi (`gandi`) client: TXT value operations with the API's per-value `PATCH` and record-level
  operations over Gandi LiveDNS (API v5) with a personal access token, with the mock `GandiMock`.
  Not verified against the live API.
- Porkbun (`porkbun`) client: TXT value and record-level operations over the Porkbun API v3, with
  the mock `PorkbunMock`; the keys travel in the body of writes and in the headers of reads. A
  change of only the priority of an MX or SRV value is refused. Not verified against the live API.
- OVHcloud (`ovh`) client: TXT value and record-level operations over the OVHcloud API's
  `/domain/zone` endpoints, with signed requests on the server's clock and a zone refresh that ends
  every write operation and is repeated by the next operation in the zone until it succeeds, and the
  mock `OvhMock`. Not verified against the live API.
- Google Cloud DNS (`google_cloud`) client: service account key authentication (RS256 JWT), public
  managed zones, record-level operations for A, AAAA, CAA, CNAME, MX, NS, SOA (read only), SRV, TLSA
  and TXT, and TXT value operations on plain values, every write an atomic change conditional on the
  rrset as read (for a new rrset, on the API refusing an addition of an existing rrset, which is not
  documented), with the mock `GoogleCloudMock`. A `413` or `429` with the reason `quotaExceeded` is
  `Rejected` with that code. Not verified against the live API.
- Azure DNS (`azure_dns`) client: public zones of a resource group through Azure Resource Manager,
  authenticated as a service principal with a client secret; record-level operations for A, AAAA,
  CAA, CNAME, MX, NS, PTR, SRV and TXT (SOA read only) and TXT value operations, every write
  conditional on the record set's etag, with the mock `AzureDnsMock`. Not verified against the live
  API.
- `zonewright-mock`: mocks for the nine new providers (`GcoreMock`, `EdgeCenterMock`, `DesecMock`,
  `DnsimpleMock`, `GandiMock`, `PorkbunMock`, `OvhMock`, `GoogleCloudMock`, `AzureDnsMock`), each
  with change reporting, `start_on` and `reset`.

## 0.2.2 - 2026-11-16

Compatible with 0.2.1.

### Added

- `rfc2136`: `list_rrsets` by zone transfer (AXFR, RFC 5936) over TCP, signed with the client's TSIG
  key; every message is verified (RFC 8945 section 5.3.1) and records of unsigned messages are read
  only once a signed message covers them. One attempt is bounded at 64 MiB on the wire, 100 000
  messages, 256 MiB of records held once decoded, `request_timeout` per message and 20 times
  `request_timeout` as a whole; up to 3 attempts for a transient failure. A signed REFUSED is
  `Forbidden`; an unsigned refusal is `Protocol`. DNSKEY, RRSIG, NSEC, NSEC3 and NSEC3PARAM are
  reported in `skipped`. `Capabilities::list_rrsets` is true for `rfc2136`, where the call answered
  `Unsupported` before: an application that lists wherever the capability allows now sends AXFR
  queries, which some name servers log as refused transfers.
- `zonewright-mock`: the RFC 2136 mock answers AXFR over TCP;
  `Control::transfer_records_per_message`, `Control::transfer_sign_every`,
  `Control::refuse_transfers`, the faults `transfer_corrupt_mac`, `transfer_unsigned_last`,
  `transfer_cut_after`, `transfer_serial_change` and `transfer_oversized_length`, and the constant
  `TYPE_AXFR`.

### Fixed

- `zonewright-mock`: a BADTIME answer of the RFC 2136 mock carries the fudge of the request (RFC
  8945 section 5.2.3) instead of 300.

## 0.2.1 - 2026-11-16

Compatible with 0.2.0.

### Added

- `ProviderCode` and `Error::provider_code()`: `Error::Rejected` and `Error::InvalidInput` carry the
  provider's own machine-readable code for a refusal, when it gave one, in a new field `code`.
  Clients that read one: acme-dns, Beget, Cloud.ru, Cloudflare, DigitalOcean, Hetzner, nic.ru,
  reg.ru, RFC 2136 (the RCODE mnemonic of RFC 2136 section 2.2, or its number), Route 53, Timeweb
  Cloud, Yandex 360, Yandex Cloud. A code is kept whole or dropped, never altered. For the HTTP
  clients, a code is dropped when it contains a secret of the client (a credential, or a token or
  signed assertion it obtained and still remembers) in any ASCII case, as itself, as the hex
  spelling of its UTF-8 bytes, or as standard or URL-safe base64 with or without padding. Part of a
  secret, or any other spelling, is not detected.
- Every call of a `Provider` method on a client of the crate emits one `tracing` event when it
  completes, with the typed client and through `AnyProvider` alike: level `DEBUG`, target
  `zonewright::operation`, message `provider operation`. Fields: `provider`, `operation`, `zone` (or
  `zones`, the count, for `check`), `name` and `rtype` where the operation has them, `outcome` (`ok`
  or the error kind) and `elapsed_ms`. Record values, TTLs, error text, the provider's error code,
  configuration, and request or response data are never included. An implementation of `Provider`
  outside the crate emits nothing.
- `rfc2136`: TSIG algorithm `hmac-sha384` (RFC 8945 section 6), next to `hmac-sha256` and
  `hmac-sha512`.
- `zonewright-mock`: the RFC 2136 mock verifies and signs `hmac-sha384`; `Seed::standard()` gains
  the key `KEY_NAME_384` with `STANDARD_SECRET_384`.

### Changed

- Documentation: `ContextOptions::russian_trusted_root` and `extra_root_certificates` now state that
  the validity dates of a trust anchor are not enforced with `TrustRoots::Mozilla` and
  `TrustRoots::None`; the Russian Trusted Root CA stays trusted after 2032-02-27 until a release
  replaces it.
- Documentation: `TrustRoots::Platform` is not available on Android; with the `platform-verifier`
  feature the crate does not compile for that target.
- Documentation: `TrustRoots::Platform` and `TrustRoots::None` say that their failure is reported by
  `Context::new` only in a build with an HTTP provider, the only kind that uses the trust settings.
- The summary of the 0.2.0 section below also points to the behavior changes listed under its
  "Fixed".

### Fixed

- Route 53: the refusal of an operation at a name whose type is held by several sets, or by a set
  bound to a health check or a traffic policy, says so, for the TXT value operations and the record
  operations alike; the TXT value operations named only aliases and routing policies.
- `zonewright-mock`: a link with a delay too long to add to the current time no longer stops
  applying changes.
- `zonewright-mock`: `link::link` reads the source again until its state and its subscription agree
  (up to eight times), so that a change made while the link is being set up is not replayed over a
  newer state, which could briefly answer an older value.
- `zonewright-mock`: the SOA in the authority section of a negative answer of `dns::DnsMock` carries
  the smaller of its TTL and its MINIMUM (RFC 2308 section 3).
- `zonewright-mock`: `dns::Data::txt` panics on a string over 255 octets, and `DnsMock::add` and
  `DnsMock::set` panic on a name with a label over 63 octets or over 255 octets in all, instead of
  sending a message that cannot be decoded; a TCP answer over 65 535 octets is sent truncated (TC)
  instead of with a wrong length prefix. A link skips, and counts in `Link::skipped`, an rrset whose
  owner name cannot be encoded and a value whose RDATA would be over 65 535 octets.
- `zonewright-mock`: `dns::DnsMock` follows a chain of 16 CNAME records to its final record, and
  answers a longer chain or a loop with the first 16 records and no SOA.

## 0.2.0 - 2026-11-16

Incompatible with 0.1 in three places, each described under "Changed": the default trust anchors of
HTTPS, SOCKS5 proxies, and SVCB/HTTPS data that is not self-consistent. Several entries under
"Fixed" also change what an application observes where 0.1 was wrong: the error kind in some failure
situations of RFC 2136, Route 53, Hetzner and reg.ru, new refusals by the TXT value operations of
nic.ru and Route 53, and the deserialization of a `raw` member of an `RrSet`.

### Added

- `zonewright-mock`: provider mocks report every change of their published records as one type,
  `changes::Change`, through a `changes::Changes` hub (`subscribe`) and the `changes::ChangeSource`
  trait: the complete rrset of a name and type after the change, in zone-file text, whatever the
  shape of the provider's API.
- `zonewright-mock`: `link::link` makes a `dns::DnsMock` serve what a provider mock holds, now and
  as it changes, with `Link::settled`, `Link::hold` / `Link::release` and an optional delay
  (`LinkOptions`). A test of an application that issues certificates over DNS-01 can point its ACME
  server at the `DnsMock`.
- `zonewright-mock`: `start_on(addr, …)` for `MockServer`, `dns::DnsMock` and the provider mocks, to
  listen on an address other than loopback (for an isolated test network shared with an ACME
  server), and `Control::reset()` to return a provider mock to its seed.
- `zonewright-mock`: `dns::Data::caa` and `dns::DnsMock::set_authoritative_answers`.
- `ContextOptions::trust_roots` (`TrustRoots::Mozilla` by default, `Platform`, `None`) chooses the
  certificate authorities a `Context` trusts. `TrustRoots::None` trusts only the roots the options
  add; with none, `Context::new` is `Error::Config`. `TrustRoots::Platform` without the
  `platform-verifier` feature is `Error::Config`.
- `ContextOptions::russian_trusted_root` (default false) trusts the Russian Trusted Root CA of the
  Ministry of Digital Development and Communications of the Russian Federation, compiled into the
  crate, in addition to `trust_roots`; `extra_root_certificates` are trusted in addition to both.
- Cargo features `platform-verifier` and `socks`, enabled by no other feature (not by
  `all-providers`). `rustls-platform-verifier` is a direct dependency only with the first; it stays
  in the dependency tree through `reqwest`, which has no rustls feature without it, but is not used
  without the feature.

### Changed

- SVCB and HTTPS data in service mode (priority not 0) must be self-consistent (RFC 9460 section
  2.4.3): a `mandatory` parameter that lists a key the record does not have, and `no-default-alpn`
  without `alpn`, are now syntax errors in text parsing, typed construction (`Svcb::to_data`) and
  wire decoding. Values 0.1.0 accepted are now refused. A provider read keeps such a value as
  non-canonical data, the inspector reports the answer as failed, and a stored `RrSet` holding such
  a value as canonical text no longer deserializes.
- The default trust anchors of HTTPS are now Mozilla's root certificates compiled into the crate
  (`TrustRoots::Mozilla`, from `webpki-roots`); the operating system's trust store is no longer
  read. To keep the 0.1 behavior, enable the new cargo feature `platform-verifier` and set
  `ContextOptions::trust_roots = TrustRoots::Platform`. A corporate or internal certificate
  authority known only to the system store needs one of those, or its root in
  `extra_root_certificates`. With `TrustRoots::Mozilla` and `TrustRoots::None` certificate
  revocation is not checked; `TrustRoots::Platform` checks it as far as the platform does.
- SOCKS5 proxies need the new cargo feature `socks`. Without it a `socks5://` or `socks5h://` proxy
  URL is `Error::Config`. `reqwest` is no longer built with its `socks` feature unless this feature
  is on.

### Fixed

- Inspector: the TTL reported for an rrset counts a record's TTL with the most significant bit set
  as zero before the smallest TTL is taken (RFC 2181 section 8).
- nic.ru: a TXT value operation refuses a zone whose record listing reports staged changes made
  after the zone lookup, as the record-level operations do.
- RFC 2136: an answer that reports a TSIG error is `Error::Auth` only when it is an unsigned
  `BADKEY` or `BADSIG` (which RFC 8945 requires to be unsigned) or when its MAC verifies against the
  request; otherwise it is `Error::Protocol`.
- `zonewright-mock`: the RFC 2136 mock's BADTIME answer carries the client's time in Time Signed, as
  RFC 8945 section 5.2.3 requires.
- RFC 2136: the refusal text for a name that holds a CNAME no longer contains a run of spaces.
- Route 53: a change status other than `PENDING` or `INSYNC` after an accepted change is
  `Error::Transient` (the outcome is unknown), not `Error::Protocol`.
- Hetzner: an action with a status other than `running`, `success` or `error`, and a 2xx answer to a
  write that does not name an action in the expected form, are `Error::Transient` (the write was
  accepted and its outcome is unknown), not `Error::Protocol`.
- Route 53: the TXT value read asks for two rrsets and refuses a name where a second set shares the
  name and type of a plain-looking one, as the record-level read already did.
- A `{ "raw": … }` member of a deserialized `RrSet` stays non-canonical instead of being parsed. A
  stored set that a client read with non-canonical values now equals a fresh read, and writing it
  back no longer replaces those records. A hand-written `raw` member whose text parses is no longer
  turned into canonical data.
- The refusal of an explicit TTL at a provider that chooses the TTL itself says so instead of naming
  a range.
- reg.ru: the TXT value operations place a listed record at its name the way the record operations
  do, ignoring white space around the listed `subname`, so both levels see the same records.
- reg.ru: a `set_rrset` or `delete_rrset` that would have to remove a listed record without a
  content is refused with `Error::Rejected` before any write, instead of failing with `InvalidInput`
  after the records it had already created or removed.

## 0.1.0 - 2026-11-16

The first release.

### Added

- Names: `DomainName` for zone and owner names and `TargetName` for names inside record data, with
  IDNA conversion, wildcard labels and `NameError`.
- The record model: `RecordType` as an open set of type codes, `Ttl`, `RrsetTtl` (the TTL an rrset
  states: `Explicit(Ttl)` or `ProviderDefault`), `RecordData` in normalized zone-file text form
  (RFC 1035) with wire conversion, and `RrSet`, the unit of every record operation; `RecordError`.
  Typed construction and parsing for TXT (`Txt`), MX (`Mx`), SRV (`Srv`), CAA (`Caa`), TLSA (`Tlsa`)
  and SVCB/HTTPS (`Svcb`, `SvcParam`).
- Provider identifiers: `ProviderId`, one variant per provider, with the persisted string
  (`ProviderId::as_str`), parsing (`ProviderId::parse`, `FromStr` with `UnknownProviderId`),
  `ProviderId::ALL`, `ProviderId::available` (the client is compiled into this build) and
  `ProviderId::meta`. The list is complete in every build, whatever features are enabled.
- Provider metadata and capabilities, present for every provider in every build: `ProviderMeta`
  (name, `verified` flag, default propagation timeout, configuration fields as `ConfigField` and
  `FieldKind`, with `ProviderMeta::field`) and `Capabilities` (the operations offered, record types
  as a `TypeSet`, read-only types, `TtlSupport`, `provider_default_ttl` as `ProviderDefaultTtl`,
  `Preconditions`, `ValueGuarantee` for the TXT value operations, whether an rrset write is one
  request and whether writes are asynchronous at the provider), with `Capabilities::supports`,
  `can_read`, `can_write` and `accepts_ttl`.
- The provider's default TTL can be read, kept and requested: `RrSet::ttl()` is `Option<RrsetTtl>`
  (`None` when no TTL is stated: a read that cannot tell, a write that leaves the TTL alone), the
  same type is the `ttl` of `add_txt_value` and of every provider's `ttl` setting, and its JSON form
  is the number or `"provider_default"`. `Capabilities::provider_default_ttl` (`ProviderDefaultTtl`:
  `Absent`, `ForNewRecords`, `Requestable`) and `Capabilities::accepts_ttl` say where; a request
  elsewhere is `Error::InvalidInput` before any request, and such a setting `Error::Config`. Every
  `ttl` key has the metadata kind `FieldKind::Ttl`. Cloudflare (`ttl: 1`), Hetzner (`null`), nic.ru
  (no `<ttl>`), reg.ru and acme-dns are `Requestable`; Timeweb Cloud is `ForNewRecords`.
- The `Provider` trait: `check`, `list_zones`, `list_rrsets`, `get_rrset`, `set_rrset`,
  `delete_rrset`, `add_txt_value` and `remove_txt_value`, with `Expect` preconditions and the
  results `CheckReport`, `ZoneCheck`, `ZoneInfo`, `ZoneListing` (with `SkippedRrset` and
  `SkipReason` for rrsets the model cannot represent), `SetOutcome`, `DeleteOutcome`, `AddOutcome`
  and `RemoveOutcome`; the report types have `new` constructors. An operation a provider does not
  offer is `Error::Unsupported` before any network request.
- `AnyProvider`, an enum that dispatches to the clients compiled into the build, built from a
  provider ID and JSON settings and credentials (`AnyProvider::from_json`).
- `Context` and `ContextOptions`: the state shared by the clients of a process (HTTP client,
  per-name locks, timeouts, user agent suffix, extra root certificates, `loopback_only` for tests,
  proxy).
- `HttpProxy`, the explicit proxy of `ContextOptions::proxy`: an `http://` or `https://` proxy
  (`CONNECT` tunnels for HTTPS endpoints, optional Basic proxy authentication) or a SOCKS5 proxy
  (`socks5://`, `socks5h://`, optional username/password authentication) that every HTTP provider
  request goes through, except requests to the hosts in `HttpProxy::exclusions`. The password is a
  `SecretString`. Proxy environment variables are ignored with and without it; SOCKS4 and URLs with
  user info are refused. Proxy credentials the proxy refuses are `Error::ProxyAuth`
  (`ErrorKind::ProxyAuth`, `proxy_auth`). RFC 2136 and the inspector do not use the proxy.
- `Error` with `ErrorKind` (stable snake_case identifiers, all of them listed in `ErrorKind::ALL`),
  `Operation`, `Error::is_retryable`, `Error::retry_after`, a constructor per kind for
  implementations of `Provider` outside the crate, and `Detail`, the redacted text an error carries.
- DNS-01 helpers in the module `dns01`: `challenge_name` and `CHALLENGE_LABEL`; `follow_cname` over
  the `CnameLookup` trait, with `CnameChain`, `CnameError`, `LookupError` and the default limit
  `CNAME_CHAIN_MAX`; `select_zone` for the zone of a name.
- Propagation inspector in the module `inspector` (feature `inspector`): `Inspector`, configured by
  `InspectorConfig` (`NsDiscovery`, `NameServer`, `IpFamilies`, `PUBLIC_RESOLVERS`), discovers the
  authoritative name servers of a zone (`Inspector::name_servers`), asks a `Question` of any record
  type at one server (`query_server`), at every server of the zone (`observe`) or through the
  recursive resolvers (`query_recursive`), each answer an `Answer`, and waits (`wait`, with
  `WaitOptions`, whose interval between rounds is at least `WaitOptions::MIN_INTERVAL`, 1 s; at most
  `InspectorConfig::max_questions` expectations per call, default 32, and `max_questions_per_round`
  questions per round, default 1024) until an `Expectation` with a `Condition` (value present, exact
  set, absent) holds at every server, with a `Report` and a `ServerReport` per name server.
  Discovery never shortens the server list: a name server without an address in the configured
  families, or at an address the policy refuses, is returned with `NameServer::not_asked`
  (`NotAsked`, `AddressRefusal`) and reported as a row that never satisfies (`Answer::NotAsked`);
  with `WaitOptions::ignore_unaskable_name_servers` such servers are left out of the condition and
  counted in `Report::unaskable_ignored`. With `InspectorConfig::accept_static_without_aa` (off by
  default) an answer without AA from a server of a static list is read by its content, never a
  referral. Errors are `InspectorError`. It also implements `CnameLookup`.
- Features: one per provider, named like its ID; `all-providers`, which enables every provider;
  `inspector`. No feature is enabled by default.
- Configuration types per provider, in `providers::<id>`: a settings type and a credentials type,
  deserialized from JSON (unknown settings keys are refused): `AcmeDnsConfig`/`AcmeDnsCredentials`,
  `BegetConfig`/`BegetCredentials`, `CloudRuConfig`/`CloudRuCredentials`,
  `CloudflareConfig`/`CloudflareCredentials`, `DigitalOceanConfig`/`DigitalOceanCredentials`,
  `HetznerConfig`/`HetznerCredentials`, `NicruConfig`/`NicruCredentials`,
  `RegruConfig`/`RegruCredentials`, `Rfc2136Config`/`Rfc2136Credentials`,
  `Route53Config`/`Route53Credentials`, `SelectelV2Config`/`SelectelV2Credentials`,
  `TimewebCloudConfig`/`TimewebCloudCredentials`, `VkCloudConfig`/`VkCloudCredentials`,
  `Yandex360Config`/`Yandex360Credentials`, and `YandexCloudConfig`/`YandexCloudCredentials` with
  `AuthorizedKey`.
- Provider clients, one type per provider in `providers::<id>`, built with `new` from the settings,
  the credentials and a `Context`. With TXT value operations and record-level operations: Selectel
  v2 (`SelectelV2`), Cloudflare (`Cloudflare`), Yandex Cloud (`YandexCloud`), Route 53 (`Route53`),
  DigitalOcean (`DigitalOcean`), VK Cloud (`VkCloud`), RFC 2136 dynamic update with TSIG (`Rfc2136`,
  without zone or record listing), Yandex 360 (`Yandex360`), Timeweb Cloud (`TimewebCloud`),
  Cloud.ru (`CloudRu`), Hetzner (`Hetzner`), nic.ru (`Nicru`) and reg.ru (`Regru`, without zone
  listing). With TXT value operations only: acme-dns (`AcmeDns`, add only) and Beget (`Beget`). The
  record types and limits of each are in `PROVIDERS.md`.
- Selectel v2 deletes an rrset that a web resource manages (`managed_by`) like any other, by
  `delete_rrset` and by the removal of its last TXT value; the delete carries the managing resource
  in the `X-Managed-By` header as read. Taking a record over from an external tool is the
  application's decision.
- Guarantees: HTTP clients use `reqwest` with `rustls` and `aws-lc-rs`; `ring`, OpenSSL and
  `native-tls` are not in the dependency tree; the crate never installs a process-wide crypto
  provider. Secrets are held in `secrecy` wrappers and never appear in `Debug` output, error text or
  `tracing` events. The crate emits `tracing` events only, without request or response bodies or
  headers.
- Minimum supported Rust version 1.99, edition 2024.
- Selectel v2 is verified against the live API (`ProviderMeta::verified` is true for it); what the
  run covered is recorded in `PROVIDERS.md`. No other client is verified yet.
- `zonewright-mock`, the stateful mock provider APIs the test suite runs against, is a published
  crate with the same version: the tests build from the package, and an application can test its own
  use of `zonewright` without live accounts. Its API may change more freely.
