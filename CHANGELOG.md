# Changelog

All notable changes to this crate are recorded in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) as Cargo applies it.

## 0.5.2 - 2026-12-12

### Added

- Readiness checks: `Inspector::wait_ready` and `wait_ready_at`, and their `Within` forms, accept
  one expectation of any record type, use a `ReadinessPolicy` and report readiness diagnostics in
  `Report::readiness`. After authority agreement, the first configured resolvers selected by the
  policy query the original name. A single stability window starts at full agreement; a failed round
  resets it, and zero stability duration succeeds on the first full agreement. The timeout includes
  discovery for a nonzero policy. Zero duration and zero resolvers retain the legacy wait without
  additional TXT queries; `wait` itself is unchanged.
- `ProviderMeta::recommended_readiness()`: Yandex 360 recommends a 60-second stability window and
  two resolvers; other providers recommend zero and zero. This policy is distinct from the existing
  propagation timeout, which is 3360 seconds for Yandex 360.

### Changed

- Yandex 360 raises `default_propagation_timeout` from 1680 to 3360 seconds. A readiness wait on
  2026-12-12 completed in 1659.6211935 seconds; the new default is at least twice that time, rounded
  up to whole minutes ([verification record](docs/verification/0.5.2.md)).

## 0.5.1 - 2026-12-10

Release 0.5.1 of `zonewright` and `zonewright-mock`.

### Added

- GoDaddy DNS provider (`godaddy`), using the Domains v3 API and a personal access token, and a
  corresponding `zonewright-mock` provider. Authenticated live read and listing requests worked; an
  SOA-filtered listing returned an empty-data placeholder with only TTL. The initial SOA parse
  failed; `get_soa` now exposes its TTL, and record listing skips the placeholder. The final live
  series passed on commit `6e2b2c9fb6ad`. NS is read only. TXT writes accept 1–256 bytes of
  printable ASCII or tab, except values wrapped in double quotes; TXT string boundaries are not
  kept. The observed forms and remaining coverage are in
  [the evidence record](docs/verification/0.5.1.md).

## 0.5.0 - 2026-12-10

Release 0.5.0 of `zonewright` and `zonewright-mock`. It adds TXT records as their character-strings
(the kept reading), the SOA of a zone (`get_soa`, `update_soa`), writes of the NS rrset at the zone
apex, DS records, typed SOA and SSHFP views, a cap on the calls of a client that run at a time with
the time bound of a call (`Provider::time_bound`), and the cooperative stop in the inspector. Which
provider offers which of the record-level extras is in `PROVIDERS.md`, table "Record-level extras",
and in each client's `Capabilities`.

### Incompatible changes

Each change, and what an application or a test edits for it:

- A `set_rrset` of the NS rrset at the zone apex is `Error::Unsupported` (part
  `OperationPart::ApexNs`) instead of `Error::InvalidInput` where the provider cannot write it
  (`Capabilities::apex_ns` is `NotWritable`): every provider but Azure DNS, DigitalOcean, DNSimple,
  Gandi, Gcore, RFC 2136 and Yandex Cloud. At those seven the write is now carried out under
  `Expect::Matches` (Azure DNS only with the name servers it assigned to the zone); `Expect::Any`
  and `Expect::Absent` stay `Error::InvalidInput`, and a `delete_rrset` of the apex NS rrset stays
  `Error::InvalidInput` everywhere. Edit: code that expects `ErrorKind::InvalidInput` for this write
  expects `ErrorKind::Unsupported` (or reads `Capabilities::apex_ns` first); code that sends such a
  write under `Expect::Matches` to one of the seven and relied on its refusal stops sending it.
- Gandi: `get_rrset` of the NS rrset at the zone apex reads the three default name servers LiveDNS
  serves (`GET …/nameservers`) where the zone has no NS records at `@`, instead of `None`. Edit:
  code that took `None` for "the provider's default servers" compares with the set read instead.
- DS values have a canonical form of their own, `<key tag> <algorithm> <digest type> <hex>`, instead
  of the generic `\# <length> <hex>`. A value stored in the generic form still parses and is
  converted, but its text no longer equals a value read from a provider or the inspector until it is
  parsed again. `set_rrset` of a DS rrset at the zone apex is `Error::InvalidInput`, and the
  inspector refuses a DS question at the apex of the zone a round asks
  (`InspectorError::InvalidInput`). Edit: parse stored DS values again (`RecordData::parse` of the
  stored text) before comparing them; write a DS rrset into the parent zone, at the child's name.
- `RrSet`'s `==` also compares the reading of TXT data (`RrSet::txt_boundaries`); `same_records`
  does not. Nothing changes for sets built and read in the default, joined reading. Edit: none,
  unless an application compares a set of the kept reading with a joined one, where it converts the
  kept set to `TxtBoundaries::Joined` with `RrSet::with_txt_boundaries` to compare joined values.
- `inspector::Within` is `Clone` and no longer `Copy`: it can hold the `StopSignal` of
  `Within::with_stop`, a handle of an `Arc`. Edit: code that uses a `Within` after moving it clones
  it or passes it by reference.
- `Provider` gains methods with default bodies: `time_bound`, `get_rrset_with`, `list_rrsets_with`,
  `get_soa` and `update_soa`. An implementation outside the crate compiles unchanged. Edit: an
  application's own wrapper that forwards to a client forwards these too, or it answers them with
  the defaults (`TimeBound::NOT_STATED`, `Error::Unsupported`, the joined read); a type that has a
  method of one of these names from another trait in scope names the trait at the call.
- New variants of `#[non_exhaustive]` enums, which a `match` must already end with a wildcard arm
  for: `Operation::GetSoa` and `UpdateSoa`, `RecordError::KeptStringsInJoinedSet`, and the
  inspector's `Answer::Stopped`, `InspectorError::Stopped` and `ChainEnd::Stopped`; a new field of
  the `#[non_exhaustive]` variant `Error::Unsupported`: `part`. Edit: none for a `match`; code that
  maps operations or error kinds to its own values adds the new ones.
- `zonewright-mock`: the public enums that will gain variants are `#[non_exhaustive]`, as the
  Timeweb Cloud mock's already were: `beget::TxtField`, `cloud_ru::NameStyle`,
  `digitalocean::NameForm`, `yandex_cloud::StrictFailure`, `yandex_cloud::ListingNames`,
  `dns::Data`, `dns::Action` and `dns::Change`. Edit: a test that matches one of them exhaustively
  adds a wildcard arm; constructing a variant and comparing values work as before.
- `zonewright-mock`: the link serves the SOA records a provider mock publishes. The Gcore,
  EdgeCenter, OVHcloud and VK Cloud mocks publish each zone's SOA, so a link serves it and a change
  of it is reported; a test that added an SOA to the `DnsMock` for such a zone has it replaced by
  the provider mock's. Edit: such a test sets the SOA through the provider mock's `Control` instead.
- `zonewright-mock`, behavior of single mocks that a test may have relied on: the reg.ru mock
  publishes every record with the zone's TTL (the TTL of its `soa` object), as the provider's name
  servers were seen to serve them, refuses `zone/update_soa` without `ttl` (`NO_PARAM` in the
  domain's entry) and answers `success` for `minimum_ttl` `4h` without applying it, as observed on
  2026-12-09; the nic.ru mock serves a TXT record as nic.ru's name servers were seen to (its
  `string` elements joined by `" "` and cut again into pieces of 255 octets), so a record whose text
  is over 255 octets is served cut otherwise than listed (a string of 255 octets is no longer
  followed by an empty string when it is alone); the Cloudflare mock takes DS by its `data` fields
  at a name with an NS record, lists the digest in upper case, and refuses DS at a name without one
  (code 9210); the Route 53 mock replaces an SOA rrset by a `DELETE` and a `CREATE` in one batch (it
  took only `UPSERT` before) and refuses a batch that leaves the apex without exactly one SOA and
  one NS rrset; the RFC 2136 mock answers DS at the name of a delegation from the parent zone, with
  authority, instead of a referral, advances the SOA serial by one with every update that changes
  the zone and does not replace the SOA (as BIND and Knot DNS do), and by default answers NXRRSET to
  a value prerequisite on an SOA an UPDATE replaced, until another change advances the serial (as
  PowerDNS 4.9.20 does; `Control::lenient_soa_prerequisite` turns this off); the Selectel v2 mock
  publishes a TXT string longer than 255 octets in cuts of 255; the Gcore mock answers a zone's
  `PUT` as Gcore was observed to on 2026-12-09 (a member left out is reset to the new zone's value,
  `nx_ttl` outside 1 to 3600 and a changed `contact` or `primary_server` are `400`, a `refresh` of 0
  becomes 5400, the serial is the Unix time of every write whatever is sent), answers `contact` as
  an e-mail address (a new zone's is the provider's), publishes the SOA with `nx_ttl` as its TTL,
  starts a zone with `nx_ttl` 300, and takes a `PUT` of the apex NS rrset; the DigitalOcean mock
  answers a domain's `zone_file` (`$TTL`, the SOA line, the apex NS records), takes and ignores a
  `data` in an update of the SOA record, refuses its `ttl` below 300 and its delete with the
  observed texts, and moves the zone file's serial with every change. Edit: a test that asserted the
  earlier answer asserts the new one, or turns the RFC 2136 mock's PowerDNS behavior off.

Unchanged by default: `ContextOptions::max_concurrent_calls` is `None`, no cap, as before. Without a
cap, `Provider::time_bound` gives the bound after a stop as `Unbounded::NoConcurrencyCap` at a
client whose uncut tail can wait behind its other calls (at its request pacing, or for a token), and
the bound of the whole call as `Unbounded::StepsNotCounted` except for nic.ru's chains.

### Added

- `RecordType` recognizes the IANA mnemonics `AIDISCA` (265) and `AIINDEX` (266). The numeric
  spellings `TYPE265` and `TYPE266` still parse and now display using their registered names.

- A cap on the calls of one client that run at a time: `ContextOptions::max_concurrent_calls`
  (`Option<NonZeroUsize>`, default `None`: no cap, as before). With `Some(n)` every client of the
  context admits at most `n` of its calls at a time and queues the rest in the order they were made;
  a call holds its place from the start of its work to its return. The wait in the queue is a safe
  point of a stop (a stopped call there has sent nothing) and counts toward a deadline and the
  `elapsed_ms` of the operation event. It is what bounds the waits behind other calls that a stop
  does not cut (design sections 3.7 and 3.9, decision 145).
- `Provider::time_bound(operation, grace) -> TimeBound`: the guaranteed upper bounds of a call of an
  operation at a client, before the call and without naming the provider: from the stop to the
  return (`after_stop`), of the whole call from its admission (`whole_call`), and under a deadline
  (`TimeBound::under_deadline`). Each is a `Bound` (`Within(Duration)`, read by `Bound::duration`,
  or `Unbounded` with the reason: `NoConcurrencyCap`, `BehindOtherCalls`, `StepsNotCounted`,
  `NotStated`). They follow from the crate's algorithm and the settings (`request_timeout`,
  `connect_timeout` for RFC 2136, the client's pacing, the cap, the grace period), not from the
  provider's speed. Calls ahead at the pacing gate or token cache must be polled when woken. At
  nic.ru, lock-taking operations have no finite whole-call bound even with a cap of one: another
  client on the same context can hold a zone or name lock. The bounds cover every operation,
  `get_soa` and `update_soa` included. The trait's default, for an implementation outside the crate,
  is `TimeBound::NOT_STATED`; `AnyProvider` and `Stoppable` forward (design section 3.7, decision
  145).
- The inspector observes the crate's cooperative stop (design section 8.15).
  `Inspector::with_stop(StopSignal)` and `Within::with_stop(StopSignal)` give a view whose calls end
  at their next safe point once the signal fires or its deadline passes: at the start of a call,
  before each question and while it is in flight, in a discovery (abandoned, nothing cached), before
  each round of a wait and in the pause between rounds, and before each name of a chain.
  `Within::is_stopped`. A stopped call returns `InspectorError::Stopped` (`cause`, `detail`, and
  what it gathered: `report` of a wait, `rows` of an observation; retryable); `resolve` ends with
  `ChainEnd::Stopped` and the links walked; a question the stop cut is `Answer::Stopped`. The
  deadline of `Inspector::within` and that of the signal compose: the earlier ends the call.
- TXT records as their character-strings, on request (the kept reading; design section 4.4,
  decisions 138 and 139). `CharacterStrings` (`new`, `from_txt`, `strings`, `joined`,
  `is_default_split`, `parse`, `to_data`, `from_data`) and `TxtBoundaries` (`Joined`, the default of
  every operation, and `Kept`; `as_str`). `RrSet::new_txt_kept`, `RrSet::txt_boundaries`,
  `RrSet::with_txt_boundaries`; a set of the kept reading serializes with
  `"txt_boundaries": "kept"`. `Provider::get_rrset_with` and `Provider::list_rrsets_with` read in a
  given reading; `set_rrset` and `delete_rrset` write and compare in the reading of their set and
  `Expect::Matches`. `Capabilities::txt_boundaries` (`TxtBoundarySupport`, and
  `Capabilities::keeps_txt_boundaries`) says where the kept reading is offered: at Cloudflare,
  nic.ru, Porkbun, Selectel v2 and Yandex Cloud, in the forms observed there, and at RFC 2136
  (below); elsewhere every kept call is `Error::Unsupported` before any request. The inspector
  compares an `Expectation` of the kept reading (`Expectation::txt_boundaries`,
  `with_txt_boundaries`) with the strings each record was served in (`TxtStrings::strings`).
  `RecordError::KeptStringsInJoinedSet`.
- The SOA of a zone: `Provider::get_soa(zone) -> SoaFields` and
  `Provider::update_soa(zone, &SoaFields) -> SetOutcome`, which changes the named fields only,
  answers `Unchanged` when they already hold, checks a named serial in serial-number arithmetic (RFC
  1982; an equal serial is no change and is not sent), sends the serial only when one is named
  except where the write carries the whole SOA record (Azure DNS, Google Cloud DNS and Yandex Cloud
  send it as read, under the write's condition on the read; RFC 2136 sends the serial as read plus
  one), reads the fields again after the write and reports a field the provider did not take as
  `Error::Rejected` with `maybe_applied` true (design section 3.10, decisions 140 and 141). The TTL
  of the SOA is set as a number; a read reports `RrsetTtl::ProviderDefault` where the SOA rrset has
  none of its own. Serialized with every write at the zone's name; stoppable at the safe points of a
  write. `SoaFields` (with `SoaFields::of`, `named`, `is_empty` and `soa`), `SoaField` (with
  `SoaField::ALL` and `as_str`), `Operation::GetSoa`, `Operation::UpdateSoa`, and the capabilities
  `get_soa`, `update_soa`, `soa_fields`, `soa_fields_by_plan` and `soa_serial` (`SoaSerial`), with
  `Capabilities::can_update_soa`. Where a provider offers them is listed below; a field outside
  `soa_fields` is `Error::Unsupported` (part `OperationPart::SoaField`) before any request. Where
  one member of a provider's API sets two fields at once (MINIMUM and the TTL at Gcore and
  DigitalOcean), both are listed and an update names both, with one value, or neither; one of them
  alone is `Error::InvalidInput` before any request (decision 149).
- `Capabilities::apex_ns` (`ApexNs`, with `ApexNs::is_writable`): whether `set_rrset` writes the NS
  rrset at the zone apex, and then only under `Expect::Matches` (decision 142): at Azure DNS
  (`WritableKeepingProviderServers`), DigitalOcean, DNSimple, Gandi, Gcore, RFC 2136 and Yandex
  Cloud.
- `OperationPart` and the field `part` of `Error::Unsupported`, for a part of an offered operation
  that a provider does not offer (the kept reading, an apex NS write, an SOA field), with
  `Error::unsupported_for` and `Error::unsupported_part`; `OperationPart::as_str` is a stable
  identifier (`txt_boundaries_kept`, `apex_ns`, `soa_field:<field>`), and `Display` names the part
  in prose.
- Typed views for SOA and SSHFP: `Soa` and `Sshfp`, with `to_data` and `from_data` (decision 144).
- DS records (RFC 4034 section 5; decision 146): `RecordType::DS` and the typed view `Ds`
  (`key_tag`, `algorithm`, `digest_type`, `digest`) with `to_data` and `from_data`. Canonical text
  `2371 13 2 1f98…`, the digest in lower-case hex without spaces; parsing accepts either case and
  whitespace inside the digest, numbers in decimal only (no algorithm mnemonics), and at least one
  digest octet; the digest's length is not checked against its type. The generic form of type 43 is
  converted to this text, so a DS value read from a provider and one seen by the inspector compare
  directly. A provider writes DS where its `Capabilities::record_types` lists the type, as for any
  type: Gcore and Route 53 as before, RFC 2136, which writes any type with a wire form, and since
  this release Cloudflare and Porkbun (below).
- The record layer refuses `set_rrset` of a DS rrset at the zone apex with `Error::InvalidInput`
  before any request: a DS rrset is data of the parent zone, at the name of a delegation. Reading
  and deleting a stray one there are not refused.
- `Inspector::discover_zone_for(&Question)` and `Within::discover_zone_for`: the zone whose servers
  answer a question with authority. For DS it is the zone of the name's parent, which is the parent
  zone at a delegation and the name's own zone elsewhere; DS at the root is `InvalidInput`.
  `resolve` finds the zone of each name by the same rule, and `observe`, `wait` and their `_at`
  forms refuse a DS question at the apex of the zone they ask.
- `dns01::select_zone`'s documentation says how to select the zone of a DS rrset: with the name's
  parent.
- Constructors for a test double of `Provider`, so it can return every value the staged-change and
  stop API returns: `StagedMark::new(pending, confirmed, unsure)`,
  `Error::with_rejection(Rejection)` (sets the reason of an `Error::Rejected`, returns any other
  error unchanged) and `TimeBound::new(after_stop, whole_call)`.
- `zonewright-mock` re-exports `serde_json` (feature `http`), beside `axum`, so a test builds the
  `serde_json` values of the HTTP mocks' public signatures with the version the mock is built with.
- `zonewright-mock`: the Yandex Cloud mock's `Control::insert_apex` gives a zone the SOA and NS
  record sets the provider creates with a zone (`yandex_cloud::APEX_SOA`, `APEX_NS`, in the form
  observed on 2026-12-09 with the host names replaced); the standard seed holds neither.

All ten previously verified providers passed their five-test live series on delegated zones for
0.5.0. Nine series ran on commit `4bc63c8f9316`. Cloudflare ran on `0cfb78e113e8` after the
concurrent delete fix. Final record counts matched the counts before the tests. The original Timeweb
Cloud probe left three provider-added SPF records; conditional removal restored the count from 32
to 29. The corrected probe was rerun on commit `91541371adc7` and left all 29 records intact. The
kept TXT probes passed at Cloudflare, Porkbun, nic.ru and Yandex Cloud. The apex tests passed at
Gcore, DigitalOcean, Yandex Cloud and reg.ru. The three temporary zones were deleted and their
absence confirmed. The provider rows record the source commits and completed DNS waits. The
[verification record](docs/verification/0.5.0.md) gives the local gate results.

Per provider (design sections 2.6, 3.6 and 11.3). The apex client tests passed at Gcore,
DigitalOcean, Yandex Cloud and reg.ru on commit `0c361f704e40`. At reg.ru the write covers MINIMUM.
Plain API probes are identified separately below.

- The kept reading of TXT at Cloudflare, Porkbun and nic.ru, in the forms observed there (live runs
  and probes of 2026-12-06 to 2026-12-09). Written as given at Cloudflare and Porkbun: `"a" "" "b"`,
  strings of 255 octets in a row (Porkbun: three), UTF-8 cut anywhere (Cloudflare). Refused after
  the read and before any write: at Cloudflare and Porkbun a record with an empty string in any
  other form (first or last, two in a row, or more strings around it; not tried), and a set in which
  a record to be created or changed holds the joined value of another record of the set in other
  strings (not observed); at nic.ru every form but the two seen served as listed, one string of at
  most 254 octets of record text and two strings of at most 19 (the strings joined by `" "`, a quote
  or backslash counted twice), and an empty string, a string that ends with a space or holds two
  spaces in a row: nic.ru lists the strings as sent, but its name servers serve a longer record cut
  again (observed on 2026-12-09 for 254 and `x`, `x` and 255, and 255, 255 and `x`; on 2026-12-08
  for 255 and another), and records of several strings between 20 and 254 octets were not tried
  (decision 149). A record another writer stored reads as the name servers were seen to serve it,
  and in a form not seen served as non-canonical data, as listed (Porkbun: quoted strings and bare
  words one string each, the empty string of `"a" "" "b"` one string, `"a""b"` as two, longer ones
  in cuts of 255, an empty quoted string in any other form as non-canonical data; nic.ru: the
  `string` elements of a record of a form it writes one string each, one element over 255 octets of
  ASCII without a quote or backslash in cuts of 255, every other record as non-canonical data
  preserving its listed elements for `Expect::Matches`; Cloudflare: unquoted content in cuts of 255
  (300 octets were served as 255 and 45), quoted content with nothing between two strings or with an
  empty string in any form but `"a" "" "b"` as non-canonical data).
- DS at Cloudflare and Porkbun (`record_types` lists `DS`), written at a name with an NS rrset, a
  delegation, as both were observed to take and serve it on 2026-12-09. Cloudflare: written from its
  fields (`data`), read with the digest the API lists in upper case; at a name without an NS rrset
  the API refuses it with code 9210, which is `Error::InvalidInput` with that code. Porkbun: written
  as `content`; a DS create where the read finds no NS record at the name is `Error::InvalidInput`
  before any write (the API answers it with a generic `CREATE_ERROR_…`).
- Cloudflare: the SOA stays unsupported and the apex NS rrset unwritable, now from a probe of
  2026-12-09 in a zone created for it: every SOA field was refused on the Free plan (code 1003), the
  zone settings report no serial, and an apex NS record was taken and listed but not served.
  `soa_serial` is `Provider`: Cloudflare moved the served serial on its own.
- The kept reading of TXT at Selectel v2 and Yandex Cloud, in the forms observed there (live runs
  and probes of 2026-12-06 to 2026-12-09). Written as given: `"a" "" "b"` at both, and at Selectel
  v2 also `"" "x"`; strings of 255 octets alone or in a row; a string that ends in a space; at
  Yandex Cloud also two records of one joined value in other cuts in one set (the API compares the
  strings of its records, not their joined values). Refused after the read and before any write:
  every other form with an empty string beside others (not observed; decision 149). A record another
  writer stored reads as the name servers were seen to serve it, and in a form not seen served as
  non-canonical data, as listed (Selectel v2: quoted strings, a longer one in cuts of 255; Yandex
  Cloud: the strings of the master-file reading, a quoted string over 255 octets as the API stores
  it, already cut, data it leaves undecided as non-canonical data; at both, a record with an empty
  string beside others in a form the client does not write as non-canonical data).
- Yandex Cloud: `get_soa` and `update_soa` of every field of the SOA record set, MNAME and its TTL
  included, as one strict `updateRecordSets` that deletes the set as read and adds the new one (the
  serial sent as read where the update names none); `soa_serial` is `Application`: the provider
  never moves it, and its API takes a smaller serial, so the client's serial-number check is the
  only guard. An MNAME or RNAME that needs an escape is `Error::InvalidInput` before any request.
  `set_rrset` writes the NS record set at the zone apex under `Expect::Matches`, in the same way;
  the API takes a set without the provider's own name servers, and so does the client. Observed live
  on 2026-12-09 in a throwaway zone: every field, MNAME included, and the apex NS set (widened,
  without the provider's servers, put back) taken, read back and served at once.
- Gcore: `get_soa` and `update_soa` through the zone's settings (`GET` and `PUT /v2/zones/{name}`).
  `get_soa` reports MNAME (`primary_server`), RNAME (`contact` with its `@` as a dot, only for an
  address whose local part is one label of letters, digits and `-`), the serial, REFRESH, RETRY,
  EXPIRE (`expiry`), MINIMUM (`nx_ttl`) and the TTL of the SOA, which is `nx_ttl` too. `update_soa`
  changes REFRESH, RETRY and EXPIRE, and MINIMUM with the TTL: one member sets both, so an update
  names both with one value from 1 to 3600 or neither, else `Error::InvalidInput` before any
  request; a REFRESH of 0, which the provider replaces by its default, is refused before any
  request. The update resends every member as read (the provider resets one left out). MNAME and
  RNAME are not offered (refused by the Free plan; their form on another plan was not observed); the
  serial is the provider's (`soa_serial` `Provider`: the Unix time of every write, a named one
  ignored). `set_rrset` writes the NS rrset at the zone apex under `Expect::Matches` (one `PUT`);
  the provider takes a set without its own name servers. DS at a name without an NS rrset is
  written, as before: Gcore takes and serves it. Observed live on 2026-12-09 in a throwaway zone:
  each offered field taken, read back and served, `nx_ttl` served as MINIMUM and the SOA's TTL, the
  apex NS set widened, without the provider's servers and put back, each served.
- DigitalOcean: `get_soa` from the SOA record (its TTL) and the domain's zone file (MNAME, RNAME,
  REFRESH, RETRY, EXPIRE, MINIMUM), without a serial: the name servers serve 0 whatever the zone
  file says. `update_soa` changes MINIMUM and the TTL of the SOA together, with one value of at
  least 300, by a `PATCH` of the SOA record's `ttl`, the one member the API changes: it sets the
  SOA's TTL, MINIMUM and the zone file's `$TTL` at once, so an update naming one of the two alone is
  `Error::InvalidInput` before any request; `soa_serial` is `Provider` (the zone file's serial moves
  with every change). `set_rrset` writes the NS records at the zone apex under `Expect::Matches`,
  creates first and deletes last, the provider's own records included; an NS record at the apex is
  created at `@`. Observed live on 2026-12-09 in a throwaway domain: the SOA's `ttl` taken (at
  least 300) and served as the TTL and MINIMUM, changes of its `data` answered `200` and ignored,
  apex NS records added and deleted, the provider's own included.
- RFC 2136: the kept reading of TXT: RDATA carries the character-strings, so every form is written
  as given and read as the server sends it, in queries and zone transfers alike. `get_soa` and
  `update_soa` of every field of the SOA RR (not the TTL of the SOA rrset, which PowerDNS keeps),
  one UPDATE that adds the new SOA RR under the prerequisite of the SOA RR as read, with the serial
  named or the serial read plus one (RFC 2136 section 3.4.2.2); `soa_serial` is `Unknown`, the
  server's. `set_rrset` writes the NS rrset at the zone apex under `Expect::Matches` as one UPDATE
  that adds the new RRs before it deletes the old ones one by one (sections 3.4.2.3 and 3.4.2.4). A
  DS rrset at the name of a delegation is read and written as any other set. From the RFCs, and run
  on 2026-12-09 against local BIND 9.20.30, Knot DNS 3.4.6 and PowerDNS 4.9.20
  (`tests/rfc2136_servers.rs`): every kept form, every SOA field offered, full and TTL-only apex NS
  replacements and DS at a delegation agree on all three. The SOA update is never sent without its
  prerequisite. PowerDNS fails a value prerequisite on the SOA it serves once an UPDATE replaced
  that SOA, until another change of the zone advances the serial, and with the zone metadata
  `SOA-EDIT` while it serves another serial than it stores; on such an NXRRSET the client reads the
  SOA again and, when it is unchanged, answers `Error::Conflict` with a hint naming these causes,
  nothing written (decision 149). At PowerDNS with its default settings a second `update_soa` in a
  row is therefore `Conflict` until a record of the zone changes. The ignored tests also record,
  through `nsupdate`, what the servers do with updates the client never sends (SOA serials lower,
  equal or greater, a stale SOA prerequisite, deletes at the apex, DS at the apex), and start
  PowerDNS without its security poll, which queried the system's resolver. Knot DNS keeps the TTL of
  an NS RR added again, so a new TTL for the apex NS rrset while one of its records stays is
  `InvalidInput` before any request. PowerDNS cannot transfer a zone holding a TXT record of 64000
  octets.
- Route 53: `get_soa` (`soa_serial` `Application`), from the documentation. `update_soa` and writes
  of the NS rrset at the zone apex are not offered: no source names the API action that changes
  them, the Developer Guide says NS and SOA records cannot be deleted, and the provider's Terraform
  resource changes them with an `UPSERT`, which is not conditional. A live run decides.
- Azure DNS: `get_soa`, and `update_soa` of RNAME, the serial, REFRESH, RETRY, EXPIRE, MINIMUM and
  the TTL of the SOA record set (`PUT …/SOA/@` with `If-Match`); MNAME (`host`) is not offered, an
  RNAME with a dot in the mailbox's local part is `Error::InvalidInput` before any request, and
  `soa_serial` is `Application`. `set_rrset` writes the NS record set at the zone apex under
  `Expect::Matches` and only with the name servers Azure DNS assigned to the zone (the write reads
  the zone's `nameServers` after the read of the set and before its `PUT`; a read of the set alone
  sends one request, as before); a set without them is `Error::InvalidInput` after the reads and
  before any write. From the documentation.
- Google Cloud DNS: `get_soa`, and `update_soa` of RNAME, the serial, REFRESH, RETRY, EXPIRE,
  MINIMUM and the TTL of the SOA, written as one change that deletes the SOA as read and adds the
  new one; MNAME is not offered, and `soa_serial` stays `Unknown`. From the documentation. In a zone
  whose rrsets the API returns with signatures (`signatureRrdatas`), the SOA is refused as every
  such rrset is: `get_soa` and `update_soa` are `Error::Rejected` before any write (whether the API
  returns them for a zone it signs itself is not documented).
- EdgeCenter: `get_soa` and `update_soa` through the zone's settings (`GET` and
  `PUT /v2/zones/{name}`): MNAME (`primary_server`, only where the account's plan allows it, listed
  in `soa_fields_by_plan`), the serial, REFRESH, RETRY, EXPIRE and MINIMUM (`nx_ttl`). The update
  resends every other setting as read, the serial only when named. RNAME (`contact`, whose form is
  not established) and the TTL of the SOA (no such setting) are not offered. From the provider's
  specification.
- OVHcloud: `get_soa` and `update_soa` through the zone's `soa` endpoint: MNAME (`server`), the
  serial, REFRESH, EXPIRE and MINIMUM (`nxDomainTtl`); the API has no RETRY, and RNAME (`email`) and
  the TTL (`ttl`, whose meaning is not stated) are not offered. The update resends every member as
  read, the serial only when named, and refreshes the zone before the SOA is read again; like every
  write of this client it ends with the refresh, which publishes whatever is staged in the zone.
  From the provider's schema.
- VK Cloud: `get_soa` (every field but the TTL; `soa_ttl` is MINIMUM) and `update_soa` of RNAME, the
  one field the API's zone update carries, sent as the e-mail address `soa_admin_email` (the first
  label of RNAME is the local part, an escaped dot in it a dot; the other labels hold letters,
  digits and `-` only). An RNAME that does not map to an address is `Error::InvalidInput` before any
  request. From the provider's OpenAPI.
- reg.ru: `get_soa` of the two SOA times its API has, MINIMUM and the TTL of the SOA, in whole hours
  or days (`zone/get_resource_records`), and `update_soa` of MINIMUM (`zone/update_soa`, sent with
  the TTL as read, without a condition: a change of the zone's TTL by another writer between the
  read and the write is set back). The TTL of the SOA is the TTL of the whole zone at reg.ru, which
  every record of the zone is served with (observed on 2026-12-08), so it is not offered: an update
  that names it is `Error::Unsupported`. Every other field reads as `None` and is
  `Error::Unsupported` in an update. Observed on 2026-12-09 in the test zone: `ttl` must be sent
  with `minimum_ttl` (`NO_PARAM` without it); MINIMUM `1h`, `2h` and `3h` were applied, read back at
  once and served 20 to 280 seconds later; `4h` was answered `success` and not applied, which the
  read after the write reports as `Error::Rejected` with `maybe_applied` true (nothing is retried).
  `soa_serial` is `Provider`: each applied change moved the served serial.
- DNSimple: `get_soa`, from the SOA system record of the listing (`update_soa` stays
  `Error::Unsupported`); `soa_serial` is `Provider`. `set_rrset` writes the NS records at the zone
  apex under `Expect::Matches` through the zone NS records endpoint (`PUT …/ns_records`, Public
  Beta, "Update the NS records for a zone"), one request with every name and no condition, so an NS
  record another writer adds after the read is dropped. That the endpoint replaces the set is
  inferred: its answer, the zone's NS records, must list exactly the names sent, otherwise the
  result is `Error::Protocol` with `maybe_applied` true. The request carries no TTL, so a plan that
  changes one is `Error::InvalidInput` before any request; the TTL the provider gives the records it
  creates is not documented. A refusal (`412` "if the account doesn't have access to the name server
  sets feature", which the documentation does not tie to `ns_names`) is `Error::Rejected`. From the
  documentation.
- Gandi: `set_rrset` writes the NS rrset at the zone apex under `Expect::Matches`; where the zone
  has no NS records at `@`, the first write creates the rrset. From the documentation.
- `get_soa` alone, the SOA not written: Selectel v2 (from the SOA record of the zone's listing; the
  SOA "cannot be edited"; `soa_serial` `Provider`), Hetzner (from the zone's SOA rrset, with its
  TTL; no source says a change is taken; `soa_serial` `Provider`) and nic.ru (from the SOA record of
  the zone listing; no write of it is documented).
- `soa_serial` where a source states it and nothing else of the SOA is offered: `Provider` at deSEC,
  Cloud.ru and Timeweb Cloud.
- `live_<id>_apex` for every provider whose client offers `update_soa` or writes the apex NS rrset
  (Azure DNS, DigitalOcean, DNSimple, EdgeCenter, Gandi, Gcore, Google Cloud DNS, OVHcloud, reg.ru,
  VK Cloud, Yandex Cloud), run only by the maintainer: in a throwaway zone named by
  `ZONEWRIGHT_LIVE_<ID>_APEX_ZONE`, refused when the public DNS delegates it, everything changed put
  back also when the test fails; at reg.ru MINIMUM in its test zone, by the maintainer's leave
  (`TESTING_PROVIDERS.md`, section 14). At Gandi the test writes nothing in a zone without NS
  records at `@`, where it would leave records the client cannot delete. Each has its mock twin.
- `zonewright-mock`: `dns::TYPE_DS` and `Data::ds`. The DNS mock answers a DS question at the name
  of a delegation from the parent zone with authority (the records, or NODATA with the parent's SOA)
  instead of a referral, and a DS question at the apex of a zone whose parent it does not serve with
  an authoritative NODATA (RFC 4035 section 3.1.4.1).
- `zonewright-mock`: the link converts SOA records, and `soa::ZoneSoa` (with `SerialPolicy`) keeps
  the SOA of a zone as zone settings for the mocks of providers that keep it so, published as a
  record for the link.
- `zonewright-mock`: the Gcore and EdgeCenter mocks keep each zone's SOA as zone settings, answer
  `PUT /v2/zones/{name}` and publish the SOA (`Control::soa`, `Control::edit_soa`,
  `Control::set_can_edit_primary_ns`); the OVHcloud mock answers the `soa` endpoint, staged and
  published by the refresh (`Control::soa`, `published_soa`, `edit_soa`, `keep_soa_member`); the VK
  Cloud mock answers `GET` and `PUT /v2/dns/{DnsUuid}` (`Control::soa`, `edit_soa`,
  `keep_admin_email`); the reg.ru mock keeps the zone's SOA times, answers `zone/update_soa` and
  lists the times in the zone's `soa` object (`Control::soa`, `Control::set_soa`); the Azure DNS
  mock can answer an SOA write with success and keep the record (`Control::ignore_soa_writes`); the
  Gandi mock answers `GET …/nameservers` (`gandi::DEFAULT_NAME_SERVERS`); the DNSimple mock answers
  `PUT …/ns_records` (`Control::set_ns_records_refusal`); the RFC 2136 mock exports
  `rfc2136::TYPE_DS`.

### Changed

- At nic.ru, the time after a stop for `set_rrset` is `Unbounded::StepsNotCounted`, including with a
  grace period. A singleton replacement may need to remove several existing records before it can
  create the new one. For `delete_rrset`, the time after a stop is also unbounded without grace;
  with grace it is bounded by the grace period plus one request timeout.
- Gandi rechecks domain visibility when LiveDNS returns HTTP 404 for the apex name-server list. A
  missing domain is `ZoneNotFound`. An unexpected response for a visible domain is a protocol error.
  A failed lookup sends no write.
- The live-test helpers stop before the next operation after a rate refusal, including a 429 that an
  idempotent read retried successfully. The mock tests cover the Gcore read and apex paths.
- The 0.5.0 cleanup probes report failed listings and unconfirmed deletions. Cloudflare,
  DigitalOcean, Gcore and Yandex Cloud read every page of the zone inventory before deleting any
  matching zone. Cloudflare verifies that the temporary zone is gone before clearing its identifier.
- The Timeweb Cloud live probe removes the SPF value that the provider adds when the probe creates a
  subdomain. It verifies ownership from the successful subdomain creation and preserves other TXT
  values. The client continues to leave provider-added records in place.
- Timeweb Cloud raises its default propagation timeout from 1800 s to 1860 s. The largest completed
  wait in the archived 2026-12-09 final series was 928.1 s.
- DigitalOcean raises its default propagation timeout from 180 s to 300 s. The largest completed
  wait in the 2026-12-10 final-series tests was 132.4 s.
- Cloudflare treats HTTP 400 with error code 81044 from a record delete as a missing record. It
  rereads the rrset before reporting success, so concurrent deletes converge and a recreated value
  is detected. This response occurred during the live series on 2026-12-10. The mock can reproduce
  this response with `cloudflare::Control::set_missing_delete_bad_request`.
- The Yandex Cloud apex probe checks the folder for an existing zone before creation. Before
  changing records or deleting the zone, it reads the zone back and verifies its ID, folder, DNS
  name, resource name, public visibility, and a random marker in its description. Cleanup after a
  lost response uses the same checks.
- `zonewright` requires `jiff` 1.1.1, the latest release (a private dependency; no type of it is
  public).
- The bound of design section 3.7 is a function of the settings: the term `(c − 1) × I` for an
  unknown number `c` of calls of a client at a time is replaced by the cap `N` (`N × I` at the
  pacing per uncut attempt, `N` exchanges at the token cache), and without a cap the bound after a
  stop is `Unbounded::NoConcurrencyCap` where such a wait can occur.
- Canonical TXT text spells its character-strings as the wire form holds them, and
  `RecordData::to_wire` encodes those strings. The text and the wire form of every value of the
  joined reading are unchanged; only values built or read in the kept reading have other cuts.
- `Stoppable` and `AnyProvider` forward the four new methods of `Provider` and `time_bound`.
- Route 53 reads and writes DS records through the canonical DS text instead of its own conversion
  to the generic form, and Gcore through the core's DS type; the values they read and write are the
  same.
- nic.ru: a change of the TTL alone re-creates each TXT record of the rrset with exactly the
  `string` elements the listing showed for it, in either reading, so another writer's record of
  several strings keeps them; before, it was re-created from its joined value cut again (a DNS-SD
  record `"txtvers=1" "rp=printers/1"` came back as one string, a listed string of 300 octets as
  two). A listed record whose elements cannot be sent unchanged (an empty one, a space at the end or
  two in a row, a character the API refuses, more than 32000 octets) keeps its TTL: the change is
  `Error::InvalidInput`, and nothing is published (edits the operation already staged for other
  records of the set are rolled back).
- `zonewright-mock`: the OVHcloud mock's `Control::pending` is also true while a change of the
  zone's SOA is staged and not yet published by a refresh; before, it looked at the records only.

## 0.4.1 - 2026-12-09

Compatible with 0.4.0, for `zonewright` and `zonewright-mock` alike: no public item is removed or
changed, and the additions (the cooperative stop, the recovery of staged changes, new error kinds,
operations and capabilities) are on enums and structs that are `#[non_exhaustive]` or on trait
methods with a default. Some behavior changes; an application may have to act on these (each is
described below): deSEC writes and Timeweb Cloud requests are paced by default, and a deSEC write
that waited reads its rrset again and can end with `Conflict`; some errors have another kind
(Porkbun's wrong secret `Auth`, was `Rejected`; a Yandex Cloud quota refusal `Rejected`, was
`RateLimited`; an RFC 2136 server's unsigned refusal `Auth`, was `Protocol`); nic.ru says
`maybe_applied` differently after a rollback; several clients now write values they refused, or
refuse values they sent; the inspector's discovery from the root gives other results for name
servers without glue; and several mocks answer as the live APIs were observed to, so a test that
relied on an earlier answer has to change. Selectel v2 fixes a defect of 0.4.0 that could drop
another writer's disabled record.

### Added

- A cooperative stop for every call of every client: `StopSignal` (a signal, an optional deadline
  given as a `Duration`, an optional grace period; `new`, `after`, `within`, `with_grace`, `stop`,
  `is_stopped`, `remaining`, `grace`; clones share the signal) and the view `Stoppable<'_, P>`
  (`Stoppable::new(&client, stop)`), which implements `Provider` and runs every call of the client
  under the signal. A stopped call ends at its next safe point (a wait, a request that only reads,
  the boundary between two steps), never abandons a write in flight, finishes its settling sections
  (at nic.ru an edit and its commit, or the rollback of a record-level write stopped between its
  edits; at a per-record provider the delete and the create that replace a CNAME or DNAME; at
  OVHcloud the closing zone refresh; at Timeweb Cloud the subdomain and the create it was added for)
  and returns the new error kind `Error::Stopped { cause, unsettled, detail, maybe_applied }`
  (`ErrorKind::Stopped`, identifier `stopped`, retryable; `StopCause`; `Error::stop_cause()`;
  `Error::stopped()` for test doubles). A call under a signal that fires a time `D` after it started
  returns by `D + g + T` (`g` the grace period, `T` the longest attempt), apart from the requests
  the stop does not cut (a CNAME or DNAME replacement past the grace period, settling without one),
  whose waits at a client's request pacing also include the client's other calls queued ahead
  (`(c − 1) × I` per attempt for `c` calls of one client at a time, `I` the interval) and, at
  nic.ru, up to `c − 1` token exchanges of other calls of up to three attempts each (design section
  3.7). With a grace period, a nic.ru call whose settling is cut leaves its edits staged and says
  `unsettled`; `settle_staged` resolves them; a stopped OVHcloud write operation whose stored
  changes still owe a zone refresh (its closing refresh cut by the grace period, or failed) says
  `unsettled`, and the client's next operation in the zone refreshes. The operation event of a
  stopped call has the outcome `stopped`.
- The time bounds of nic.ru's operations in isolation and of the tail after a stop, at the default
  settings, in design section 3.7: computed from the constants of the code and held to it by a
  request-count test; the other clients by shape.

- Recovery of staged changes after a stop (nic.ru). `Provider::staged_state(zone)` reads whether a
  zone holds staged, uncommitted changes and the mark this `Context` holds for it (`StagedState`,
  `StagedMark`, `PendingResolution`), without settling or writing anything.
  `Provider::settle_staged(zone, resolution)` lets an application that keeps a journal of its intent
  declare the staged changes its own after a restart and resolve them: `Resolution::Rollback`,
  `Resolution::Commit` (publishes whatever is staged, another writer's edits included), or
  `Resolution::CommitIf(&[StagedChange])`, which commits only when the staged zone differs from the
  published one by exactly the named rrset changes and otherwise changes nothing; the result is
  `Settled`. The capability `Capabilities::staged_changes` says which providers have staged state
  (nic.ru only); for the others both calls are `Error::Unsupported` before any request. New
  `Operation` variants `StagedState` and `SettleStaged`. The nic.ru client reads the published zone
  from its latest version (documentation sections 4.3.2 and 4.3.3; observed on 2026-12-08 to hold
  what was committed and not what was staged), and `live_nicru_recovery` covers the recovery against
  the live API.
- `Error::rejection()` and `Rejection`: a typed reason on `Error::Rejected` (a new field `reason`)
  that tells staged changes without a mark of this context (`ForeignStagedChanges`), own staged
  changes of unknown outcome (`OwnStagedChangesUnknown`) and a conditional commit whose expectation
  did not hold (`StagedChangesNotAsExpected`) from an ordinary refusal (`None`).
- `Capabilities::check_and_list_zones_cancel_safe`: `check` and `list_zones` may be dropped at any
  point, true for every provider, nic.ru included (they exchange a token and list the zones, and
  touch neither staged changes nor marks). `Capabilities::cancel_safe` keeps its meaning.
- `zonewright-mock`: the nic.ru mock serves the zone's versions (`GET …/revisions` and the zone file
  of the latest at `GET …/revisions/{n}`; the numbering and the file's layout are the mock's own)
  and `Control::unstage` takes a staged record away.
- `zonewright-mock`: the RFC 2136 mock's `Fault::run` runs a hook once a request has been read and
  before it is answered, as the HTTP mocks' `Fault::run` does, and `Fault::on_write` is a fault for
  the next UPDATE with records in its update section, not one of prerequisites only.
- RFC 2136: ignored tests that run the client against BIND 9, Knot DNS and the PowerDNS
  Authoritative Server on loopback (`tests/rfc2136_servers.rs`; design section 13.4, item 23, now
  settled with what the runs of 2026-12-08 observed).
- The fourteen clients not yet verified against the live API have the five ignored live tests of
  `TESTING_PROVIDERS.md` and the mock-backed twin of their assumptions test.
- The live tests send nothing after a rate refusal, the cleanup and the standard probes included,
  and print the announced names (`common::live::body_ended`), and a conformance scan holds every
  live test's cleanup to it (`live_tests_send_nothing_after_a_rate_refusal`); the unverified
  clients' live tests send every write through the `settle` helpers and print `NOT ASKED` after a
  failed write. Under the mock the helpers no longer settle an unknown outcome by a read, the twins
  give each of the two clients a context of its own, and a refusal the live run prints as an
  observation is a failure there.

### Changed

- `zonewright-mock`: the RFC 2136 mock answers a query for a name that does not exist from the
  wildcard of its closest encloser (RFC 4592), as BIND, Knot DNS and PowerDNS do; the prerequisites
  of an update are not expanded.
- Hetzner: the removal of a TXT value names each text once in its request, also when the rrset holds
  the value more than once (two writers adding one value at once might leave it twice); it named the
  text once per copy, which the reference does not say the API accepts. The API identifies a record
  by its value within an rrset (its OpenAPI description), so the one text names every copy.
  `zonewright-mock`: the Hetzner mock stores a value added twice to one rrset once.

- nic.ru boxes the work of each call (one allocation per call). Without the box, an application's
  `async fn` that awaited a nic.ru write through `Stoppable`, or joined the reads and writes of a
  nic.ru client called directly, failed to compile on stable compilers with the default
  `recursion_limit` ("queries overflow the depth limit"). Every method of `Stoppable` also boxes the
  client's future, as `AnyProvider` does (one allocation per call), so that the view adds no size or
  depth of its own whatever the client. The documentation of `Provider` and of `AnyProvider`
  ("Futures") now says that this limit is a hard error on stable compilers for a future's layout,
  besides the nightly warning for its `Send` proof.
- Selectel v2: after probes of the live API on 2026-12-08, the client writes TTLs from 5, the bound
  the API states and was seen to store and serve (5, 6, 30 and 58), instead of the documented 60:
  the `ttl` setting and `Capabilities::ttl` take 5 to 604800; and it writes HTTPS and SVCB values
  with an `alpn` identifier that holds `-` (`h3-29`), a `keyNNNNN` value with `-` or spaces, and a
  `mandatory` list that names a `keyNNNNN`, and a CNAME target with an escaped dot (`a\.b.`), each
  seen accepted and served; before, these were `Error::InvalidInput` before any request. Parameters
  in alias mode stay refused (the API refuses them). `zonewright-mock`: the Selectel v2 mock answers
  as observed that day: it takes these forms and `"\256"` in TXT content, gives the API's texts for
  an unterminated or interrupted TXT or CAA string, an unknown or repeated HTTPS key, parameters in
  alias mode, an invalid AAAA, a non-hexadecimal SSHFP fingerprint and an owner name with an escaped
  label (`400` `contains_space`); an update without `comment` keeps the comment and an
  `X-Managed-By` on an update no longer sets the managing resource; a `DELETE` with a body is
  accepted, and one with an `X-Managed-By` that is not a UUID is `400` with `location`.
- nic.ru: after probes of the live API on 2026-12-08, the client writes and reads CAA rrsets (an
  element the documentation does not show; values of printable ASCII without a space, `"` or `\`,
  the forms seen; a listed value with a space at an end is non-canonical data), writes TXT values
  that start with a space or hold U+0080 to U+009F (served as written), and refuses a TXT value
  longer than 32000 octets before any write: a string of 65535 octets was taken and committed by the
  API and the zone was then no longer published, and 32000 octets is the longest value seen
  published (2000 to 32000 octets were; nothing between 32000 and 65535 was tried).
  `zonewright-mock`: the nic.ru mock takes, lists and publishes CAA, publishes an empty string after
  a TXT string whose length is a multiple of 255 octets (as the name servers were seen to serve it),
  and refuses an unknown zone version with `409`, code 4037.

- Porkbun: the client follows what probes of plain requests showed on 2026-12-07 and 2026-12-08.
  - `set_rrset` writes SSHFP, HTTPS and SVCB (alias and service mode, with the parameters
    `mandatory`, `alpn`, `port` and `ipv4hint`), a null MX (`0 .`) and an SRV "no service"
    (`0 0 0 .`; the root with other numbers, not tried, stays refused), and CAA with any tag and
    values with `;`, spaces, backslashes and UTF-8 (sent as `\DDD`); until now each was refused with
    `Error::InvalidInput`. A CAA value with a double quote is still refused: the name servers served
    it without the quote.
  - TXT values with control octets, the octet 0 included, and with octets that are not UTF-8 are
    written, as `\DDD` escapes. An empty value, which the API refuses, is still refused before any
    write.
  - TXT content another writer stored is read as the name servers serve it in every form tried:
    `\DDD` modulo 256, a backslash before another character that character, a backslash at the end
    dropped, bare words between quoted strings strings of their own, and a quote that never closes
    part of the text. Content that was non-canonical data before reads as a value now.
  - A change of only the priority of an MX or SRV value is an edit of that record in place; it was
    refused with `Error::InvalidInput` (delete the rrset, then set it).
  - An MX exchange or NS target that reads as an IPv4 address (`192.0.2.1.`) is refused before any
    write: the API refuses it. It was sent and refused by the API.
  - The smallest TTL the client takes is 60 (it was 600), in the `ttl` setting, in a write and in
    the metadata: the account of the live runs stored 60 to 599 as sent, and its name servers served
    a set written with 60 with that TTL.
  - A wrong secret, answered `INVALID_API_KEYS_002`, is `Error::Auth`; it was `Error::Rejected`.
- `zonewright-mock`: the Porkbun mock follows the same observations: duplicates of TXT and of other
  types answer as observed, the general create error answers the forms the API refused, a create
  ignores members its schema does not list, a `name` that includes the domain is taken as relative,
  a wrong secret is `INVALID_API_KEYS_002`, `/ping` carries the `x-ratelimit-*` headers observed,
  ALIAS is published as a CNAME, and TXT content is published by the rules above. New:
  `Control::set_account_min_ttl`.
- reg.ru follows what probes of plain calls showed on 2026-12-07:
  - TXT values with a backslash are written: the client sends each `\` doubled, as the name servers
    read the stored text as a zone file does, and reads listed content the same way (`\\` as `\`,
    `\` before a letter as the letter), so a foreign text with such a backslash is a value now
    (before: non-canonical data). Content with a backslash and a `"` at both ends, which was not
    observed, stays non-canonical data, so it is never decoded twice. TXT values with the control
    characters 0x01, 0x02, 0x0D, 0x1F and 0x7F inside are written; a value that begins or ends with
    a control character, where none was tried, is refused before any request, and so is a value with
    a line feed, as one with a tab already was (the API drops both).
  - A CAA rrset with a tag other than `issue`, `issuewild` and `iodef`, or flags other than 0 and
    128, is refused with `Error::InvalidInput` before any write; the API refuses them
    (`TAG_INVALID`, `FLAGS_INVALID`).
  - `zonewright-mock`: the reg.ru mock answers as observed. The same address added twice is stored
    once (was twice); an AAAA record is listed with `prio` null; a missing parameter is `NO_PARAM`
    in the domain's entry (was `PARAMETER_MISSING` for the whole call); an unknown function is
    `INVALID_ACTION` there (was `NO_SUCH_COMMAND`); no `domains` is `PARAMETER_MISSING` (was
    `NO_DOMAIN`); a `dname` with a trailing dot is `INVALID_DOMAIN_NAME_FORMAT`; credentials inside
    `input_data` are `ACCESS_DENIED_FROM_IP` (was `PARAMETER_INCORRECT`); a removal compares its
    `subdomain` as sent (was in lower case) and its content without the spaces around it, and an
    empty content is no content; a line feed is dropped from a TXT text and a TXT text of more than
    1024 characters is refused; a backslash in a TXT text escapes the next character when served
    (was dropped); CAA tags, flags and a backslash in a value are refused (`TAG_INVALID`,
    `FLAGS_INVALID`, `CAA_INVALID`) and a CAA value with a `"` is not served; an HTTPS target other
    than `.` is `HTTPS_TARGET_INVALID`; a name without the trailing dot in a value is absolute when
    its last label is `com`, `net`, `org` or `ru` and relative to the zone otherwise, `@` is the
    zone; a wrong password is `USER_AUTHENTICATION_FAILED` (was `PASSWORD_AUTH_FAILED`) and an
    unknown user name `ACCESS_DENIED_FROM_IP` (observed on 2026-12-08). A test that relied on an
    earlier answer has to change.
- nic.ru: an error after a rollback that discarded every edit of the call (a record-level write that
  failed part-way, a stop included) says `maybe_applied: false`, since nothing was published and
  nothing of the call is staged; 0.4.0 said `true` there and `false` only after a refused commit
  that was rolled back (decided by the maintainer on 2026-12-08). The `false` needs a record listing
  after the rollback that shows the published zone as the call read it; another writer's commit in
  between keeps `true`. A rollback or commit of what an earlier operation left staged counts as a
  change of the call: an error after it says `true`, also after a refused leftover commit that was
  rolled back, which 0.4.0 answered `false`.
- nic.ru: a `settle_staged` that fails after an attempt of unknown outcome leaves the zone's mark
  unconfirmed, so that the next operation refuses the zone instead of rolling back staged changes
  that may be another writer's; a grace period that ends a leftover's commit or rollback before any
  attempt was sent leaves the leftover's mark as it was. The published zone of a conditional commit
  reads an owner named like a record type (`mx IN MX …`) correctly.
- Every wait of a call for another call (the token cache, a lookup another call makes, the pacing
  gate) ends at a stop; a CNAME or DNAME replaced by a delete and a create completes its create
  after its delete whatever the grace period; the RFC 2136 connect is a safe point for updates too.
- The per-name lock, nic.ru's zone lock, the transport's waits and attempts, the poller and the
  layers check for a stop; without a `Stoppable` every check is a no-op and nothing changes. Design
  decision 26 is rewritten (a call can be bounded from inside), 113 and 114 are amended.

- Gcore: after probes of the live API on 2026-12-07, the client writes and reads PTR, HTTPS, SVCB
  and DS rrsets (`Capabilities::record_types`; HTTPS and SVCB with the `alpn` parameter only, the
  one seen accepted), CAA values with double quotes, spaces and text outside ASCII (not a value that
  begins and ends with `"`, a lone `"` included), and TXT values that are empty or hold any control
  octet, NUL included; a TXT value of more than 4000 characters is now refused before any write, as
  the API refuses it. A listed TXT or CAA string with a quote at one end only, a `\` at its end,
  before a character outside ASCII or before one or two digits, or a raw tab, is read as the name
  servers were seen to serve it, where it was non-canonical data. EdgeCenter, which shares the code,
  is unchanged. `zonewright-mock`: the Gcore mock creates an rrset on a `PUT` of a missing one,
  answers a read of a name with a trailing dot, in upper case or outside the zone with `404`,
  ignores `id` and `filter_set_id` in a write, answers pickers as `filters` too, refuses a TXT
  string of more than 4000 characters, takes PTR, HTTPS, SVCB and DS in the forms seen, and serves a
  `\` at the end of a string as nothing, as the API was observed to.

- `zonewright-mock`: the Porkbun mock treats `ttl` as the live API was observed to on 2026-12-06: a
  create without one, or with 0, gets 600; a value below 60 is raised to 60 (`ACCOUNT_MIN_TTL`, the
  minimum of the account observed); 60 to 86400 is stored as sent; a larger one is refused with
  `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`. It refused anything below 600 with
  `INVALID_INPUT`. The client's smallest TTL is 60 (see the Porkbun entry above).

- Yandex 360: what the client writes follows the probes of the live API of 2026-12-07. The root
  (`.`) is written as the exchange of a null MX (`0 .`), the target of an SRV "no service"
  (`0 0 0 .`) and a CNAME target; it stays refused with other MX or SRV numbers and as an NS target,
  which were not tried. A TXT value may hold a tab, a newline and the other control characters
  U+0001 to U+001F inside (the API stores and serves them); a value that begins or ends with a
  control character, U+0000, U+007F and U+0080 to U+009F stay refused. A CAA value may hold a double
  quote and a backslash, which the API stores and lists escaped; a CAA value that ends with a double
  quote, or holds text outside ASCII (stored as its A-label), is refused with `InvalidInput`. A CAA
  record listed with a quote or a backslash in its value is now read as that value instead of
  non-canonical data, and its TTL can be changed; a value listed between quotes without escapes, the
  form the documentation describes, is non-canonical data.
- Yandex 360: `ProviderMeta::default_propagation_timeout` is 1680 seconds (it was 1200). The longest
  wait of a live run for the domain's name servers that ended took 828 seconds, more than half of
  the old default.
- Inspector: discovery from the root (`NsDiscovery::Iterative`) remembers the delegations it follows
  below the top-level domains and starts later walks at the deepest one it may use, so a check of
  many names or zones in one domain asks the servers of its top-level domain once instead of once
  per discovery: twenty names of one zone through `discover_zone_of` take 44 questions instead
  of 63. Every discovery still asks a root server first and judges that answer as before; while the
  delegations do not change, the memory never adds a question to the root, and it leaves one out
  only where every server at glue of a cut it lets the walk skip would have failed. A remembered
  delegation is used only when that discovery's root gives, as glue for its top-level domain, the
  address of the top-level server it was learned through, and only delegations reached from there
  through glue alone are remembered: none below a name server whose address had to be looked up.
  What an interceptor at the configured root hint addresses said is not used after it through the
  memory (lists cached while it was there are kept for `ns_cache_ttl`, as in 0.4.0). A remembered
  delegation is used for at most 30 s; a list found through it lives in the list cache as in 0.4.0,
  no longer than `ns_cache_ttl` from when the oldest delegation behind it was learned; so what a
  server answering at top-level or zone addresses said is bounded by `ns_cache_ttl` after it said
  it, as without the memory. While the delegations do not change, the lists and errors are those of
  a discovery without the memory, unless without it the discovery would run out of its 160 questions
  or its `discovery_timeout`; only the questions change. When a remembered delegation's servers do
  not answer usefully (silent, lame, refusing, or whose names no longer have an address), the
  discovery asks the parent again and follows a delegation that changed, in the same call, after the
  old servers' timeouts; a delegation that changed while its old servers still answer can be
  followed for up to 30 s after it was learned, now also for a zone whose list was not cached, and a
  list found through it is kept until `ns_cache_ttl` after the delegation was learned. A delegation
  is remembered for at most 30 s, whatever `ns_cache_ttl` allows, and no longer than the smallest
  TTL of its referral. At most 512 are kept; no failure is. One answer at a root address unlike a
  root server's empties the memory under the top-level domains of that discovery, for every
  discovery: a network that does that repeatedly loses the saving, never correctness. `ns_cache_ttl`
  zero turns the memory off with the list cache. No public item is added or changed.

- nic.ru: the TTL a client accepts, in the `ttl` setting, in a write and in the provider's metadata
  (`TtlSupport::PerRecord`, the `ttl` field), is 0 to 2147483647 instead of 30 to 86400. The live
  API took and served every TTL between (observed on 2026-12-07); the narrower range was the
  client's own and refused TTLs the API takes.
- nic.ru: an SRV rrset at `_service._protocol` followed by further labels (`_sip._tcp.label`) is
  written; the client refused it before. A name of the form with a service the API does not take
  (`_svc._tcp.label`) is no longer refused by the client; the API refuses it at the `PUT`
  (`Error::Rejected`, code 4315), before anything is staged. Observed on 2026-12-07.
- `zonewright-mock`: the nic.ru mock answers a request that is not well-formed XML with `400`, code
  4008, as the live API was observed to (it answered `200`, code 4004). It also answers as observed
  on 2026-12-07: a token it never issued `401` (code 4097), an unknown service `404` (4009), an
  unknown zone `409` (4028), an unknown record `409` (4035), an `rr` without its type's element
  `400`; a commit with a CNAME next to other data or two CNAMEs at one name is refused (`409`, codes
  4023 and 4025); spaces at the end of a field are removed, at its start kept; an SRV name is taken
  only in the observed forms, with a service and a protocol from a list (`_sip` and `_tcp` observed,
  the rest invented). A test that relied on the earlier answers has to change.
- `zonewright-mock`: the Cloudflare mock takes host names (CNAME, MX, NS and PTR `content`, the SRV
  `data.target`) in upper case or with a final dot and stores them in lower case without it, and an
  AAAA address in its lower-case form, as the live API was observed to on 2026-12-07; it refused
  such a host name with `400`, code 9000.
- Cloudflare: after probes of the live API on 2026-12-08, the client writes and reads SSHFP, HTTPS
  and SVCB rrsets (`Capabilities::record_types`; HTTPS and SVCB with the parameters `mandatory`,
  `alpn`, `no-default-alpn`, `port`, `ipv4hint` and `ipv6hint` only, in the forms seen stored and
  served: service mode with at least one parameter, not alias mode), a null MX (`0 .`), an SRV "no
  service" (`0 0 0 .`), CAA values outside ASCII, and TXT values with control octets, octets that
  are not UTF-8, and UTF-8 text of more than 255 octets; it refused all of these with `InvalidInput`
  or `UnsupportedRecordType`, and TXT values with a zero octet. A TXT value is still refused when it
  is empty (the API refuses it); a CAA value with a backslash, which the API drops, is refused now
  as one with a control character was. TXT content another writer stored without quotes and with a
  backslash, and quoted content that is not a sequence of quoted strings, is read as the name
  servers were seen to serve it, where it was non-canonical data; a CAA `value` the API states with
  `\DDD` escapes is read as the octets they name.
- `zonewright-mock`: the Cloudflare mock answers as the live API was observed to on 2026-12-08: a
  wrong token `401` with code 1000 (it was 10000); a zone identifier that is not hex `404`, code
  7003; a type it does not know code 9002, an A without an address 9005, `proxied` on another type
  9004, an MX without `priority` 9100, a host-name target it refuses 9007, a CAA without `data`
  9101, a CNAME next to an A or another CNAME 81053, a `per_page` out of range 9205 (each was code
  9000); a proxied record with an explicit TTL is stored as automatic instead of refused; a name
  outside the zone is taken as relative to it; a `PATCH` that names another type or name is applied;
  TXT content that is not a sequence of quoted strings, an unknown escape and an escape above 255
  are stored as observed instead of refused; SSHFP, HTTPS and SVCB records are taken by their
  `data`, the root as an MX or SRV target, a bare `no-default-alpn` in an HTTPS or SVCB `value` is
  stored as `no-default-alpn=""`, and a CAA value outside ASCII is stored as `\DDD` escapes with a
  backslash dropped. A test that relied on the earlier answers has to change.
- DigitalOcean: CAA `issue` and `issuewild` with the value `;` alone ("no CA may issue") and an SRV
  "no service" (`0 0 0 .`) are written; the client refused both with `InvalidInput`. A probe of the
  live API on 2026-12-08 saw both stored and served as sent. Other values with `;` and the root as
  any other SRV target stay refused.
- `zonewright-mock`: the DigitalOcean mock answers as the live API was observed to on 2026-12-08:
  the refusal texts and statuses; the final-dot rules for MX, CNAME and NS; host names kept without
  the final dot; `@` for a target equal to the domain; relative SRV targets; an exact `name` filter;
  lenient paging (`per_page` 0 or 201 and `page` 0 answered `200`). A test that relied on the
  earlier answers has to change.
- `zonewright-mock`: the DigitalOcean mock's answers carry the `ratelimit-limit`,
  `ratelimit-remaining` and `ratelimit-reset` headers the live API sends, and
  `digitalocean::rate_refusal` builds the observed `429` refusal (body and headers) for the fault
  queue.

- deSEC: requests are paced by default. The client spaces its writes (create, change, delete of an
  rrset) to one domain by the new setting `min_write_interval_ms`, 5000 ms by default (0 turns it
  off; at most 60000), with one gate per domain; reads are not spaced. deSEC documents 15 rrset
  writes a minute per domain (and 2 a second, 100 an hour, 300 a day), and before this change a
  client sent writes as fast as they came, so a series of more than 15 a minute would be refused
  part way with `Error::RateLimited`. The default keeps one client within the per-minute limit; the
  hourly and daily limits are not paced, and a write refused for any of them still ends with
  `Error::RateLimited` carrying the provider's wait, `maybe_applied` false. A stop ends a pacing
  wait (`Error::Stopped`). A write that waited at the pacing reads its rrset again after the wait
  and is sent only when the rrset is as the operation read it, else `Error::Conflict` with nothing
  written, so the wait does not widen the window in which another process loses its change.
  `zonewright-mock`: `desec::Control::set_write_limit` with `desec::WriteLimit`
  (`WriteLimit::documented()`, 15 a minute) enforces a per-domain write limit in a sliding window,
  answering `429` with `Retry-After`; off by default.
- Timeweb Cloud: the client spaces its requests by the new setting `min_request_interval_ms`, 60 ms
  by default (0 turns it off; at most 60000). The provider refused reads after 175 within 4 s (`429`
  without a stated wait, observed on 2026-12-07), and one read lists the zone and each of its
  subdomains, so a zone with many subdomains, or several operations of one client at once, could
  reach that rate. The default stays below every rate the live runs saw accepted.
- `zonewright-mock`: the Timeweb Cloud mock answers the read of a domain the account does not have
  with `404` `not_found` "Not found", and the delete of a subdomain that does not exist with `404`
  `not_found` "Domain or subdomain not found", as observed on 2026-12-07.
- Timeweb Cloud: documented, after the probes of 2026-12-07 and 2026-12-08, that an SRV record whose
  service lacks its underscore (`sip`) is accepted by the API and stops the publication of the whole
  zone until it is deleted, and that only the path of its owner name `sip._tcp.<name>` deletes it.
  The client already refused such an SRV rrset before any request and deletes one another writer
  made through that path; a test now covers both. The rate refusal can also be `503` with an HTML
  page (311 reads in 9 s), which the client reports as `Transient`.
- `zonewright-mock`: the Timeweb Cloud mock answers as the probes of 2026-12-07 and 2026-12-08 saw:
  a TXT value above 2048 octets, the SRV service `_SIP`, the protocol `_xyz` and a type outside the
  six it holds (NS) are `400` `validation_error`, a service of more than 24 characters is `400`
  `bad_request`; the messages of the paging, `ttl`, `priority` and `port` checks are the observed
  ones; an update with another `type` changes the record's type (`400` before); a record is not
  found through the path of another name that begins with an underscore; an SRV record made with a
  service without an underscore is deleted and updated through its owner name only.
- Yandex Cloud: after probes of the live API on 2026-12-07, the client writes CAA records with any
  tag (it wrote only the five tags of the provider's record types page) and SVCB and HTTPS records
  with `ech` and with numbered keys `keyN` whose value needs no quotes (`Error::InvalidInput`
  before). It reads as the canonical absolute name an NS, PTR or ANAME value without the trailing
  dot, `@` as an SRV, SVCB or HTTPS target as the root `.`, an SVCB or HTTPS `echconfig` as `ech`,
  and TXT data in which a quoted string touches an unquoted one (`"a"b`) as two strings, as the name
  servers were seen to serve them; each of these was non-canonical data before.
- `zonewright-mock`: the Yandex Cloud mock answers as the live API was observed to on 2026-12-07:
  the texts of a refused JWT; more than 1000 additions refused; a quota of 1000 record sets
  (`Control::set_record_set_quota`) answered `429` with code 8; the refusal texts of a CNAME next to
  other data, a bad AAAA or TLSA value, a name with an escape, `@` as CNAME, ANAME, NS, PTR or MX
  data, an unterminated TXT quote and a long quoted TXT string with escapes; `@` as an SRV or SVCB
  target accepted and published as the root; any CAA tag, `ech`, `echconfig` and numbered SVCB keys
  accepted; `"a"b` accepted; the listing ordered by name and type and filtered by `name="..."`; an
  unknown method answered as an unknown zone. A test that relied on the earlier answers has to
  change.
- Both crates require `serde` 1.0.230; version 1.0.229, the earlier minimum, was yanked. The test
  certificates are made with `rcgen` 0.14.12.
- The ten verified clients were run again against their live APIs on 2026-12-09, from the release
  commit `c8025ce7e358`: the five standard live tests of each, and for Gcore, Selectel v2 and nic.ru
  their paging, rate and recovery tests; all passed. `PROVIDERS.md` records the series, and the
  sanitized logs are in `live/logs/`.

### Fixed

- RFC 2136: records a wildcard answers for a name that does not exist are no longer taken for
  records at the name. An add of the wildcard's value there reported `AlreadyPresent` and stored
  nothing, its removal `RrsetDeleted`, `get_rrset` returned the wildcard's set and `set_rrset` with
  `Expect::Absent` failed `PreconditionFailed` (observed against BIND 9.20.30, Knot DNS 3.4.6 and
  PowerDNS 4.9.20 on 2026-12-08). A read that finds records now sends one more request, an UPDATE of
  the prerequisite "name is in use" alone, which changes nothing; NXDOMAIN means that the name holds
  nothing. A read that finds records costs two requests instead of one.
- RFC 2136: an unsigned NOTAUTH or REFUSED answer to a signed request, which Knot DNS and PowerDNS
  send for a key they do not accept, a clock difference (PowerDNS) and a zone they do not serve
  (Knot DNS), was `Error::Protocol`; it is `Error::Auth`, unverified, with a text that names every
  cause, and a write answered so says `maybe_applied`. `check` reports a zone answered so as not
  found, is `Error::Auth` when no zone got a signed answer, and without zones reports
  `credentials_verified` false when the server answers its query so.
- RFC 2136: the text of `Error::Forbidden` for a REFUSED update also names the server's checks of
  the zone: BIND refuses an MX whose target inside the zone has no address record.
- Selectel v2: a write could drop another writer's disabled record (present in 0.4.0). The client
  read an rrset by a listing filtered by name and type, and the live API leaves out of such a read
  (and of a read by ID) the disabled records of an rrset that also holds an enabled one (observed on
  2026-12-08); the whole-set update built on that read then carried only the enabled records. The
  client now reads the rrset from the zone's listing without filters, which states every record (one
  request for a zone of up to 1000 rrsets). `zonewright-mock`: the Selectel v2 mock leaves disabled
  records out of a filtered read, a read by ID and the answer to a create, as observed.
- Inspector: discovery from the root and name servers without glue. When the address of a zone's
  name server can only be found through a chain of other name servers without glue, 0.4.0 returned
  the zone's own NS set for a chain of one or two lookups; for three it returned the parent's
  delegation (`Discovery::from_delegation` true, not cached) although the zone's servers had not
  been asked; for four or more it failed with `NoNameServers` ("the A address of name server ...
  could not be established from the root"). Every such chain now gives the zone's own NS set, which
  is cached, within the 160 questions and `discovery_timeout` of a discovery; such a discovery asks
  more questions (4 + 2n for a chain of n lookups in the tests, up to seven tried), and a long
  chain, hostile or not, can use the whole 160. A chain that can never be resolved (zones that name
  each other's servers without glue) fails as before. A failed address lookup is not repeated within
  a discovery: when the servers at the end of such a chain are silent, each is asked once (one query
  timeout each) and the discovery ends with the error "the A address of name server ... could not be
  established from the root". 0.4.0 asked them twice for a chain of one or two lookups (with one
  silent server, 6 s and that error; with more than one, it ran into `discovery_timeout` and ended
  in `TimedOut`), once for three, and not at all from four on, where it gave up at once with that
  error.
- Yandex Cloud: an addition over the account's quota of record sets is `Error::Rejected` with the
  provider's code 8. The API answers it `429` without `Retry-After` (observed on 2026-12-07), and
  the client reported `Error::RateLimited`, which invites a wait and a repeat that cannot succeed
  while the quota is reached. Nothing is written in either case.
- Yandex Cloud: a CAA value with a backslash other than that of `\"` that another writer stored is
  read as non-canonical data. The API lists it as sent but the name servers serve it with the
  backslash dropped (observed on 2026-12-07), and 0.4.0 read it as a canonical value no name server
  serves.

- Documentation: where a refusal happens. A value that `set_rrset` does not write is refused after
  the operation's read and before any write, not before any request; the TXT value operations refuse
  it before any request. The rustdoc, `PROVIDERS.md`, the design document and the tests' comments
  said "before any request" for the record level in places (DigitalOcean, Yandex 360, Timeweb Cloud,
  reg.ru, nic.ru, Gcore, Porkbun, Yandex Cloud); the entries of earlier releases below that say so
  for a `set_rrset` refusal of a value mean before any write. No behavior changed.
- Documentation: Porkbun's module documentation and `PROVIDERS.md` say that an MX or NS target that
  reads as an IPv4 address (`192.0.2.1.`) is refused before any write, as the API refused it,
  although Porkbun documents an IPv4 address as allowed there.
- Documentation: the docs of `zonewright-mock` build with warnings denied for every feature alone
  and for none. A link to an item of a feature that is off leads to the crate's "Cargo features"
  section, or is plain code text in a module's documentation. The gates in `README.md` and the
  design document include `RUSTDOCFLAGS="-D warnings" cargo hack doc --no-deps --each-feature`.

## 0.4.0 - 2026-12-07

Incompatible with 0.3. An application that matches errors or reads provider metadata has to look at
"Changed": `Error::RateLimited` and the inspector's `NoNameServers` carry a new field, five
configuration fields are described as `FieldKind::Json`, several TTL bounds follow what the live
APIs accept, and tests that use `zonewright-mock` need changes: its mocks refuse input they used to
take, some public items are removed, and some public structs and enums gained fields or variants, so
a struct literal or an exhaustive `match` over them stops compiling (the entries under "Changed"
name each, with its replacement). Stored settings can stop working: a Timeweb Cloud `ttl` of
`"provider_default"`, a Porkbun `ttl` above 86400 and a DNSimple `account_id` above 9007199254740991
are now `Error::Config` when the client is built. A stub given as the root hint of
`NsDiscovery::Iterative` that answers every zone with authority now ends in `RootUnreachable` (use
`NsDiscovery::Static`). How TXT data already stored at a provider reads back changes for several
clients (Porkbun, Gcore, EdgeCenter, nic.ru, Timeweb Cloud and others; see "Changed"): an existing
record can read as another value or as non-canonical data. Ten clients are now verified against the
live API; `PROVIDERS.md` says for each what the runs covered.

### Added

The inspector's additions below are additive: no existing call changes its signature or its
behavior, and an application that uses none of them needs no change.

- Discovery of a zone's name servers from the root, without any resolver:
  `NsDiscovery::Iterative(roots)`, and `NsDiscovery::from_root()` for it with the root hints
  compiled into the crate (`inspector::ROOT_SERVERS`, the thirteen root servers over IPv4 and IPv6
  as IANA publishes them). The inspector follows the delegations from the root to the zone, takes
  the zone's own NS set from one of its servers, and establishes each name server's address the same
  way. Glue is used only on the way down, only for names the referring server answers for, and only
  where the address policy accepts the address. A discovery asks at most 160 questions, one at a
  time, within `discovery_timeout`. `InspectorConfig::ip_families` decides which root servers, glue
  and address records are used. Discovery through resolvers is unchanged and remains the default.
  The root hints are a setting, so a test can point them at a stub server that answers as a root
  server does (see "Fixed").
- The crate does not fall back to resolvers when the root cannot be reached. The error says so
  (below), and the application chooses what to ask instead, for example `query_recursive`.
- `InspectorError::NoNameServers` has a field `cause`, a `DiscoveryFailure`: `TimedOut`,
  `RootUnreachable` (no root server gave a usable answer), `NotDelegated` (a server answered with
  authority that the name is not a delegated zone) or `Other`. `RootUnreachable` and `NotDelegated`
  come from discovery from the root only. `InspectorError::is_retryable()` is false for
  `NotDelegated`.
- `Inspector::discover` returns a `Discovery`: the name servers of a zone together with their zone
  and an `NsSource` that says where the list came from (`Static`, `Recursive` or `Iterative`).
  `Inspector::observe_at` and `Inspector::wait_at` ask exactly the servers of a `Discovery`, without
  a discovery of their own and without the cache, so a check made of several calls reads all of its
  rows from one list. `Report` has a field `source`. `Discovery::into_servers` gives the servers by
  value.
- `Inspector::within(budget)` returns a `Within`: the same calls (`discover`, `name_servers`,
  `query_server`, `query_recursive`, `observe`, `observe_at`, and the CNAME lookup for
  `dns01::follow_cname`) with one deadline for all of them, `budget` after the call to `within`. A
  question the deadline cuts is `Answer::Timeout` and the answers that arrived in time are kept; a
  discovery it cuts is `NoNameServers` with the cause `TimedOut`. `Within::remaining` says how much
  of the budget is left.
- `Inspector::discover_zone_of(name)` finds the zone an arbitrary name belongs to and that zone's
  name servers, for a name whose apex the application does not know (a mail exchanger, a PTR name, a
  subdomain, the target of a CNAME). The result is a `Discovery` whose `zone()` is the apex; it pins
  `observe_at` and `wait_at` like the result of `discover`. The name does not have to exist; a name
  below a delegated child zone belongs to the child; an empty non-terminal and a name that is a
  CNAME belong to the zone that holds them. The zone is read from the answer to `name SOA`: from the
  servers the delegations lead to (`Iterative`), from the resolvers (`Recursive`), or from the
  servers of the static list (`Static`, where a stub has to answer SOA questions with the zone's SOA
  record in the answer or the authority section). `discover(zone)` is unchanged. The zone found for
  a name is cached for `ns_cache_ttl`, like the list.
- `Inspector::resolve(question)` asks a question at the authoritative servers of the zone its name
  belongs to and follows CNAME records, also into other zones. The `Resolution` holds one
  `ChainLink` per name asked (the name, its zone, the source of the server list, the answer of every
  server) and a `ChainEnd` (`Answered`, `Loop`, `TooLong`, `Conflict`, `InvalidTarget`, `Failed`).
  The limit and the loop rule are those of `dns01::follow_cname`; the limit is the new setting
  `InspectorConfig::max_cname_links` (default 8, at most `InspectorConfig::CNAME_LINKS_CEILING`,
  16). A CNAME that some servers of a zone answer and others do not is followed, and
  `ChainLink::servers_agree()` is false for that name.
- `Discovery::from_delegation()` and the field `Report::from_delegation` say when a list of name
  servers is the delegation the zone's parent holds and not the zone's own NS set: discovery from
  the root returns that list when no delegated server answers for the zone. Such a list is never
  shortened: a delegation with an NS value that cannot be read, with more than 16 NS names or with
  more than 8 glue addresses of one name and family is an error, as for the zone's own NS set.
- `Within` has `discover_zone_of`, `resolve`, `wait` and `wait_at`. A wait through `Within` ends at
  the earlier of its own timeout and the deadline, with discovery counted against the deadline;
  `Report` has a field `deadline_reached`, true when the deadline ended the wait.
- `InspectorConfig::root_unreachable_ttl` (default zero, off): how long a discovery from the root
  that ended with `RootUnreachable` is remembered. Until then every discovery from the root fails at
  once with that cause and sends nothing, and `InspectorError::NoNameServers` says so in its new
  field `remembered`, the age of the remembered failure. A root server that answers a discovery that
  was already under way ends the period early.
- `Inspector::root_unreachable() -> Option<Duration>`: the age of a remembered unreachable root, or
  `None` when none is remembered; it asks nothing, so an application can choose the source of a
  check before starting it.
- `InspectorConfig::servfail_retries` (default 0, off; at most
  `InspectorConfig::SERVFAIL_RETRIES_CEILING`, 3): within one round of `observe`, `observe_at`,
  `wait`, `wait_at` and the links of `resolve`, a question a name server answers with SERVFAIL is
  asked again at once at that server, up to this many times, and the row holds the last answer. The
  question and its repeats share one `query_timeout` and the deadline of `Within`, so the time
  bounds of a round and of a wait do not change. Discovery and the resolvers are not repeated.
  `ServerReport::servfail_retries` counts the repeats sent to a server in the last round. For
  authoritative servers that answer SERVFAIL to a share of the questions, which kept a wait that
  needs every server to agree in one round from being satisfied.
- `InspectorConfig::report_no_route` (default false, off) and `NotAsked::NoRoute`: a question of a
  round (`observe`, `observe_at`, `wait`, `wait_at`, the links of `resolve`) that the host cannot
  send at all (opening the socket fails with `EAFNOSUPPORT`, or connecting it or sending the first
  datagram fails with `ENETUNREACH`, `EHOSTUNREACH` or `ENETDOWN`) is `Answer::NotAsked(NoRoute)`
  instead of `Answer::Failed`, so an address the host has no route to, such as an IPv6 address on a
  host without working IPv6, is told apart from a server that does not answer. With the setting on,
  `WaitOptions::ignore_unaskable_name_servers` also leaves out of a round's condition a server none
  of whose questions could be sent in it, and `Report::no_route_ignored` counts them; a name server
  reachable over the other family is still waited for there. Off, the row is `Failed` with the text
  of the network error, as before, and the option leaves out what it did before.
- `InspectorError::NoNameServers` has a field `answered_unlike_a_root`: with the cause
  `RootUnreachable`, true when at least one root address answered with a message a root server does
  not send (an answer without AA that is no referral, an authoritative answer about a name below a
  top-level domain, `REFUSED`, `SERVFAIL`, another error code), false when every root address asked
  stayed silent or gave a network error. It tells a network that answers DNS itself from one that
  lets no DNS through; a remembered failure (`root_unreachable_ttl`) carries the value found then.
  False for every other cause.
- `Answer::Records` has a field `served_txt`, a list of `TxtStrings` (`value`, `lengths`): for a TXT
  answer, how each record was served, as the lengths of its character-strings in order. For
  diagnosis only: the values, comparisons and conditions are unchanged, `Answer`'s `PartialEq` does
  not compare the field, and it is empty for other types and in `Answer::records`.
- A walk from the root gives up at the root after two root servers that do not answer, instead of
  waiting for each of the thirteen in turn: a root that drops DNS is reported as `RootUnreachable`
  after two query timeouts (6 s with the defaults) where the discovery timeout used to end the
  discovery first, with the cause `TimedOut`. A root server that answers something unusable costs no
  time and does not count.
- A walk from the root that finds no server of a zone cut to ask says how many of the cut's
  addresses the address policy refused, for which reasons, and names
  `InspectorConfig::allow_private_addresses`.
- `zonewright-mock`: a `DnsMock` in the role `Recursive` puts the SOA record of the closest name at
  or above the name a negative answer ends at into the authority section, when the data holds one,
  as a resolver passes on the SOA of the zone that answered. Without such a record the authority
  section is empty as before.
- A test, `tests/feature_isolation.rs`, that keeps two promises about a build with the feature
  `inspector` alone (README, "Inspector"): it depends on no HTTP stack, no TLS stack and no provider
  code, and the requirement on `hickory-proto` is a compatible range, so that an application on the
  same release line resolves one copy.

The additions to the metadata and the errors below answer findings of an application that builds its
account forms from `ProviderMeta` and calls the clients. They add items; what they change in the
existing metadata is listed under "Changed".

- `Error::detail(&self) -> Option<&Detail>`: the text of an error without the prefix of its kind,
  for the nine kinds that carry one (`Config`, `InvalidInput`, `Auth`, `Forbidden`,
  `PreconditionFailed`, `Conflict`, `Transient`, `Rejected`, `Protocol`), `None` for the others. An
  application that stored the detail by matching every variant, with `Display` as the fallback,
  calls it instead; a variant with a detail that a later version adds is covered.
- `ProviderMeta::constraints`, a list of `FieldConstraint`: the rules of a provider's configuration
  that involve more than one key. `FieldConstraint::ExactlyOne(keys)`, `AtLeastOne(keys)` and
  `AllOrNone(keys)`, with `FieldConstraint::keys` and `FieldConstraint::holds(given)`;
  `ProviderMeta::violated_constraints(given)` returns the constraints a set of given keys breaks.
  Declared: Selectel v2, exactly one of `project_id` and `project_name`; Yandex Cloud, at least one
  of `folder_id` and `zone_ids`; reg.ru, `tls_cert_pem` and `tls_key_pem` together or not at all.
  The clients enforced these rules before; only the help texts stated them. A conformance test
  builds each client with every combination of the keys and compares the result with the
  declaration.
- `FieldKind::Json { shape }` with `JsonShape::Object` and `JsonShape::ObjectOrArray`: the field
  takes a JSON document, as a string holding its text. See "Changed" for the fields that have it.
- `FieldKind::MAX_SAFE_INTEGER` (2^53 − 1): no bound of a `FieldKind::Integer` lies beyond it in
  either direction, so the bounds are exact in a consumer that reads JSON numbers as doubles. A
  conformance test holds every integer field to it.
- `Capabilities::list_is_transfer`: `list_rrsets` is a zone transfer (AXFR) from a DNS server, which
  the server's operator may log or refuse. True for RFC 2136, false for every other provider.
- `Capabilities::cancel_safe`: dropping the future of a call leaves nothing behind that later calls
  do not settle on their own. False for nic.ru, where a write dropped after its first edit was sent
  can leave staged changes that make the client refuse the zone until they are committed or rolled
  back by hand; true for every other provider. An application must not drop a call where it is
  false.
- `Capabilities::provider_added_records`, with `ProviderAddedRecord` (`rtype`, `data`, `when`) and
  `AddedWhen`: the records a provider puts at a name of its own accord when the client creates a
  record there, which the client never removes. Timeweb Cloud lists its TXT record
  `v=spf1 include:_spf.timeweb.ru ~all`, which appears at a name that needed a new subdomain
  (`AddedWhen::NewSubdomain`); every other provider lists none. An application reads the name after
  a create and removes what it does not want with `remove_txt_value` or `delete_rrset`.
- Documentation, without a change of behavior:
  - every `#[non_exhaustive]` enum of the metadata (`FieldKind`, `JsonShape`, `FieldConstraint`,
    `TypeSet`, `Preconditions`, `TtlSupport`, `ProviderDefaultTtl`, `ValueGuarantee`) says how an
    application reads a variant it does not know;
  - `RrSet::new`, `RecordData::is_canonical` and `Provider::set_rrset` say what a write does with a
    non-canonical member: one the rrset at the provider holds with exactly that text is left as the
    provider has it, and one it does not hold is `Error::InvalidInput` after the read and before any
    write;
  - `Capabilities::txt_plain_only` says what the flag tells about `set_rrset` of a TXT set;
  - the `Provider` trait and `Error::maybe_applied` say that the crate has no way to tell whether a
    dropped or expired write is still in flight, why, and what an application does instead (design
    section 13.3, decision 114);
  - `ContextOptions` says what is not adjustable: the number of attempts of a request and the TLS
    configuration (design section 13.3, decisions 113 and 66);
  - `PROVIDERS.md` says that the Selectel v2 client, configured with `project_name`, needs the
    project's ID from the identity service's token answer, which an emulation has to state.

### Changed

- `serde_json` is required at 1.0.157 or later: earlier releases are affected by RUSTSEC-2026-0649
  and RUSTSEC-2026-0650 (a `RawValue` read from a map skips validation; a deeply nested value can
  overflow the stack).

- `inspector::Answer` implements `PartialEq` by hand, so that the new `served_txt` of
  `Answer::Records` is not compared (see "Added"); every comparison gives what it gave before. A
  constant of type `Answer` can no longer be used as a pattern in a `match`; compare with `==`.
- Porkbun: the client spaces its requests by the new setting `min_request_interval_ms`, 1000 ms by
  default (0 to 60000; 0 turns the spacing off), and operations take longer: about a second per
  request, two seconds for an add of a TXT value. The provider refused about two requests a second,
  sent one at a time, about once every three minutes, and one a second held (observed on
  2026-12-07); a create refused so ends as `Error::RateLimited` and is reported `maybe_applied`.
- Porkbun: a requested MX or SRV set with the same exchange or target at two priorities is refused
  with a text that says it cannot be written; it advised deleting the rrset first, which does not
  help. A change of only the priority of a value keeps the advice.
- DigitalOcean: the default propagation timeout is 180 seconds instead of 120. The longest wait for
  the name servers in the live tests of 2026-12-07 was 63.9 s (the absence of a deleted rrset that
  had been served with a TTL of 60), and the default is at least twice the longest wait observed.
- DigitalOcean: TXT values with a space (also at either end), a double quote, text outside ASCII and
  more than 255 octets are written, by `set_rrset` and by the TXT value operations; `txt_plain_only`
  is false for this provider. The live API takes the `data` of a TXT record as the value itself,
  states it back as sent and serves its octets, a long value in strings of 255 (observed on
  2026-12-06; a space at either end on 2026-12-07). Refused with `Error::InvalidInput` before any
  request: a value with a backslash and an empty value, which the API refuses (`422`), a value that
  is not UTF-8, and a value with a control character, which the API stores but does not serve as
  stored (a tab, observed on 2026-12-07). Reading changes with it: `data` that begins with a double
  quote is the value with its quotes, as the name servers serve it, and no longer zone-file text, so
  a record someone created with `"v=spf1 -all"` in quotes reads as that text with the quotes.
- DigitalOcean: the largest TTL the client accepts is 2147483647 seconds instead of 86400, in the
  `ttl` setting, in a write and in the provider's metadata (`TtlSupport::PerRecord` and the `ttl`
  field). The old bound was an assumption; the live API stored a TTL of 86401, 604800 and 2147483647
  as sent and refused one below 30 (observed on 2026-12-06). A write with a TTL above 86400,
  `Error::InvalidInput` until now, is sent.
- Porkbun: the largest TTL the client accepts is 86400 seconds; it was 2147483647. The live API
  refuses anything larger with an error that names no reason (observed on 2026-12-06), so a setting
  or an rrset with a larger TTL is now refused before any request (`Error::Config`,
  `Error::InvalidInput`), and `Capabilities::ttl` and the `ttl` field's bounds say 86400.

- Metadata an application reads, changed in ways that need a look when upgrading. No signature
  changed: `ProviderMeta`, `Capabilities` and the enums are `#[non_exhaustive]`, so the new fields
  and variants compile everywhere, and what changes is what a `match` or a generated form meets.
  - Five fields that hold a JSON document have the kind `FieldKind::Json` where they had
    `FieldKind::Multiline`: Yandex Cloud `zone_ids` and `authorized_key`, Google Cloud DNS
    `managed_zones` and `service_account_key` (shape `Object`), and acme-dns `registrations` (shape
    `ObjectOrArray`). `FieldKind::Multiline` now stands for text that is not JSON (the two PEM
    fields of reg.ru). An application that matches on `FieldKind` adds an arm for `Json`, rendered
    as a multi-line input whose text is sent as a string; without the arm these fields, three of
    them required, fall into its arm for unknown kinds. The values the clients accept are unchanged.
  - DNSimple `account_id`: the upper bound of the field is `FieldKind::MAX_SAFE_INTEGER`
    (9007199254740991) where it was `i64::MAX`, which a browser cannot hold in a number. The
    client's validation has the same bound: an `account_id` above 9007199254740991 is now refused
    (`Error::Config`), which no real account id is known to reach.
  - Selectel v2 `project_name`: the help text also says that the client takes the project's ID from
    the identity service's token answer.

- `Error::RateLimited` has a new field `code`, and `Error::provider_code` returns it: a provider
  with several limits names the one that was reached. reg.ru's client carries it
  (`IP_EXCEEDED_ALLOWED_CONNECTION_RATE` or `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE`); the other
  clients have no such code to give.

- reg.ru: the client follows what its live API was observed to do on 2026-12-06 (live tests and two
  probes; the observations are recorded in the code and in section 13.4 of the design, items 21, 24,
  30 and 43).
  - The record-level operations read and write CNAME, MX, NS, SRV and CAA besides A, AAAA and TXT;
    `Capabilities::record_types` lists them. A listing reports MX and SRV rrsets as values (they
    were in `skipped` as `NotPlainRecords`) and CNAME, NS and CAA rrsets as canonical data (they
    were non-canonical). HTTPS is read and not written: `record_types` and `read_only_types` list
    it, `get_rrset` returns an HTTPS rrset, and a listing reports one as values where its content
    has the one form that was observed (it was in `skipped`) and as non-canonical data otherwise.
  - TXT values: `Capabilities::txt_plain_only` is now false. The API does not enforce the
    alphanumeric-only rule of its documentation, so the TXT value operations and `set_rrset` take
    printable ASCII with spaces and `"` inside or at one end, of any length the API takes. They
    refuse a value with `\` (the name servers serve the text without it), a value with a `"` at both
    ends (the API strips quotes around a text), a value with a space at either end (the API drops
    it), and anything outside printable ASCII (the API refuses text outside ASCII and drops a tab).
    A listed TXT text with a `"` at its start and none at its end is read as that text. A listed TXT
    text with a `\` is no longer read as a value: it is non-canonical data at the record level and a
    foreign value to the TXT value operations.
  - Every add is followed by a read of the zone, as every removal already was: an operation makes
    one more request for each record it creates. An add the API answered `success` whose record is
    not listed afterwards is `Error::Protocol`.
  - `min_request_interval_ms` defaults to 3000 (was 1000), the average the documented limit of 1200
    requests an hour allows. With requests 1 s apart the API refused every request after the
    twelfth, for more than a quarter of an hour. An application that set the interval itself keeps
    its value.
  - `ProviderMeta::default_propagation_timeout` is 600 s (was none): a change took up to 297 s to
    reach every name server.
  - An SRV rrset at a name that does not begin with a service and a protocol label (`_sip._tcp`) is
    refused with `Error::InvalidInput` before any write; the API refuses it with `SERVICE_INVALID`
    (observed 2026-12-07). A delete at such a name is not refused.
  - After a removal, the read that confirms it also looks for the other records of the name and type
    that were listed before: when one is missing the operation fails with `Error::Protocol` and
    `maybe_applied` instead of reporting success. How the API matches a removal's content was
    observed for one case, so a removal that takes more is not passed over; another writer that
    removes its own record at that moment causes the same error. A removal content of nothing but
    white space and double quotes is refused before any request, like an empty one.
  - A removal the API answers `RR_NOT_FOUND` is no longer `Error::Rejected` when the record is gone
    (another writer removed it): the operation succeeds. When the record is still listed the error
    is `Error::Protocol`, as for a removal answered `success` that removed nothing.
  - `zonewright-mock`: the reg.ru mock answers as the live API was observed to. Errors about a
    function's parameters come in the entry of the domain; `zone/add_txt` takes printable ASCII and
    stores nothing for a text the name holds in any letter case; a removal that matches nothing is
    `RR_NOT_FOUND`, and one of an MX, NS or SRV record needs `priority`; the listing states `prio`
    as a number and holds the zone's own NS records; names are stored in lower case; quotes around a
    TXT text are stripped; `zone/add_https` exists and `zone/add_svcb` is refused; published records
    have the TTL 86400, and a TXT text is published without its backslashes. As observed on
    2026-12-07: `zone/add_txt` drops spaces at either end of a text and a tab, stores other control
    characters, refuses an empty text with `NO_PARAM` (was `TEXT_NOT_FOUND`) and a text of more than
    1024 characters with `TEXT_TOOLONG` (the limit was 2048); `zone/add_mx` refuses the root as
    `mail_server` (`MAILHOST_INVALID`); `zone/add_srv` refuses the root as `target`
    (`TARGET_INVALID`) and a `service` that does not begin with two labels that begin with `_`
    (`SERVICE_INVALID`). `Seed` has a field `name_servers` and `Record` a field `prio`;
    `Control::add_record_with_prio`, `Control::remove_records` and `Control::set_loose_removal` (a
    removal that also takes records whose content only begins with the given one or differs in
    letter case, neither observed) are new. A test that relied on an earlier default (a second copy
    of a text being stored, `success` for a removal that matches nothing, a refusal of a hyphen in a
    text) has to change.
- Yandex 360, nic.ru, reg.ru, Timeweb Cloud, Porkbun, Cloudflare and DigitalOcean are verified
  against the live API (runs of 2026-12-06): `ProviderMeta::verified` is now true for the seven, and
  `PROVIDERS.md` lists what the runs covered and what they did not.
- Yandex Cloud is verified against the live API (runs of 2026-12-06): `ProviderMeta::verified` is
  now true for it, and `PROVIDERS.md` lists what the runs covered and what they did not.
- Selectel v2: what "verified" covers is widened from TXT values to the record level by the runs of
  2026-12-06; `PROVIDERS.md` lists it.
- Gcore is verified against the live API (runs of 2026-12-05 and 2026-12-06):
  `ProviderMeta::verified` is now true for it, and `PROVIDERS.md` lists what the runs covered. The
  client's behavior is unchanged; the observations are recorded in the code and in section 13.4 of
  the design (item 31). `PROVIDERS.md` now states the TTL range and that the account's plan sets a
  higher minimum (120 on the Free plan), below which the API refuses the write (`Rejected`).
- Gcore: TXT values are no longer limited to plain text. Probes of the live API on 2026-12-07 showed
  that a TXT string carries backslash escapes and loses a surrounding pair of double quotes; the
  client now writes any value at both levels (`set_rrset` and the TXT value operations) as one
  string with `\` and `"` escaped and control octets as `\DDD`, UTF-8 as it is, of any length, and
  `Capabilities::txt_plain_only` is false for Gcore. Still refused before any request: an empty
  value, a value with a NUL octet and one that is not UTF-8. A listed string is read as the name
  servers serve it (`a\b` as `ab`, `\065` as `A`); one the probes do not settle (a surrounding quote
  pair, a `\` at its end) is non-canonical data. EdgeCenter, whose API shares the code but was not
  observed, keeps to plain values. `zonewright-mock`: the Gcore mock stores and publishes TXT
  strings as observed.
- Gcore: SOA is no longer among the client's record types (it was listed read only): the live API
  holds no SOA rrset, answers a read of it with `404` and lists none (observed on 2026-12-07). A
  `get_rrset` of SOA is now `UnsupportedRecordType` before any request, where it was `Ok(None)`.
  `zonewright-mock`: the Gcore mock answers a create of an existing rrset with `409` (it answered
  `400`), gives an rrset written without `ttl` or with `ttl` 0 the TTL 600 (it gave 300 and refused
  0), and refuses a `ttl` above 2147483647, as the live API was observed to.
- A question of a discovery from the root that is answered with a referral has the kind `referral`
  in its `tracing` event. No existing event changes.
- Selectel v2: the record-level operations read and write DNAME, HTTPS and SVCB (they were listed
  only). The live API takes HTTPS and SVCB content only in its own spelling: parameters in key
  order, the `alpn` value unquoted, the `ech` and `keyNNNNN` values quoted (observed on 2026-12-06).
  The client writes that spelling: a priority and a target, and in service mode `mandatory`, `alpn`
  (identifiers of ASCII letters, digits, `/` and `.`), `no-default-alpn`, `port`, `ipv4hint`, `ech`,
  `ipv6hint` and `keyNNNNN` (a value of ASCII letters and digits). The spelling of
  `no-default-alpn`, `ech` and `keyNNNNN` is the one the API stated when it refused another; the
  live test then wrote each through the client, and the API accepted it and the name servers served
  it. Any other value (another character in an `alpn` identifier or a `keyNNNNN` value, parameters
  in alias mode) is refused before any request with `Error::InvalidInput`; one the rrset already
  holds is kept as it is. `get_rrset`, `set_rrset` and `delete_rrset` of these three types answered
  `Error::UnsupportedRecordType` before.
- Selectel v2: a listing that comes in more than one page (more than 1000 zones, or 1000 rrsets of a
  zone or under a name filter) is returned only when its pages agree: no identifier twice, and as
  many items as every page stated. The live API was observed to repeat an rrset at a page boundary
  and to leave another out (2026-12-06, pages of 2). The client then reads the whole listing again,
  up to three times, and fails with `Error::Protocol` when no attempt is consistent. Before, such a
  listing was returned with the rrset missing. A listing of one page is unchanged.
- Selectel v2: `Capabilities::txt_plain_only` is false. `add_txt_value` and `remove_txt_value` take
  a value of any bytes (see "Fixed").
- Selectel v2: an error for a `401` of the DNS API carries the title of the HTML page the API
  answers with ("401 Authorization Required"), where it carried the beginning of the page's markup.
- Selectel v2: the runs of 2026-12-06 against the live API are recorded in `PROVIDERS.md`, in the
  code and in section 13.4 of the design (items 17, 21 and 44).
- `zonewright-mock`: the Selectel v2 mock answers as the live API was observed to on 2026-12-06.
  Error bodies carry the API's codes (`bad_request`, `rrset_not_found`, `zone_not_found`,
  `this_rrset_is_already_exists`) and texts; an unknown record type is `400` with `location`, where
  it was `422`; an invalid token is answered with the API's HTML page (`UNAUTHORIZED_PAGE`, new);
  two equal contents in one write are refused with `422`; TXT content must be quoted strings
  separated by one space; DNAME, HTTPS and SVCB content is checked, and content that is not in the
  API's spelling is refused as the API refuses it; `limit` outside 1 to 1000, a `ttl` above 604800
  and an empty `records` list are `400` with `location`, where they were `422`; a `ttl` from 5 to 59
  is accepted, and one below 5 and a write without `ttl` are `400` with `location`, as observed on
  2026-12-07 (below 59 the mock refused with `422` before). `Control::repeat_at_page_boundaries`
  (new) makes page requests repeat an item and leave one out, as the live API did. The module
  documentation lists what is observed and what is still invented. A test that relied on the earlier
  texts or on equal contents being accepted has to change.
- Yandex Cloud: the client follows what the live API was observed to do on 2026-12-06 (a probe of
  plain requests, the listing, and the zone's name servers; the observations are recorded in the
  client's modules and in sections 11.2, 11.3 and 13.4 of the design, where item 26 and the Yandex
  Cloud parts of items 17, 40 and 41 are settled). The provider is listed as verified (above), and
  `PROVIDERS.md` says what the runs covered.
- Yandex Cloud: `Capabilities::txt_plain_only` is false. `add_txt_value` and `remove_txt_value` take
  a value of any bytes, and `set_rrset` writes a TXT value with `"`, `\` or a byte outside printable
  ASCII, which it refused with `Error::InvalidInput` before. Such a value is sent as quoted strings
  of at most 255 octets with the escapes `\"`, `\\` and `\DDD`; text outside ASCII is never sent as
  such, because the API refuses it. A plain value is still written unquoted by the value operations.
  A value whose text does not fit one data element of 1024 characters is `Error::InvalidInput`.
- Yandex Cloud: the record-level operations read and write TLSA, and `Capabilities::record_types`
  lists it; `get_rrset`, `set_rrset` and `delete_rrset` of TLSA answered
  `Error::UnsupportedRecordType` before. The provider's documentation does not list the type and
  earlier versions of this crate said the API does not accept it; the live API accepted a TLSA
  record set.
- Yandex Cloud: a CNAME target or an MX exchange that the API returns without the trailing dot is
  read as the canonical absolute name (`www` as `www.`), which is what the provider's name servers
  serve; it was non-canonical data before. A `set_rrset` that asks for that value is now `Unchanged`
  and leaves the provider's text alone, where it replaced the record before, and `Expect::Matches`
  with the absolute value holds. In values of other types such a name, and `@` in any value, are
  still non-canonical data.
- Yandex Cloud: requests name a record set by its absolute lowercase name with the trailing dot, the
  zone's own name at the apex. They carried the name relative to the zone and `@` for the apex
  before; the API takes a name without the trailing dot as relative even when it ends with the
  zone's name, and `@` was never observed.
- `zonewright-mock`: the Yandex Cloud mock answers as the live API was observed to on 2026-12-06,
  and its module documentation separates what is documented, observed and invented. An
  `updateRecordSets` is answered with an operation that is already done and carries the applied diff
  (`Control::set_operation_polls` still makes it pending, which the API documents and the run did
  not show; the default was one poll). A failed condition of the strict call is `400` with code 9
  and one of the three observed messages (it was `404`, `400` and `409`); a missing record set, an
  unknown zone identifier, a request without a live token and a folder that does not exist answer
  with the observed status, code and message (the folder was `403`). A record set name without the
  trailing dot is relative to the zone even when it ends with the zone's name, and a name with an
  uppercase letter is refused, where the mock lowercased it. TXT data are stored as sent, also
  unquoted with spaces, `;` or parentheses, and a string of more than 255 octets is split (both were
  refused); text outside ASCII and equal elements are refused with the observed messages; TLSA is
  accepted. The published form of TXT data is the master-file reading the name servers were seen to
  serve. A JWT is refused for a lifetime over an hour with the observed message, and no longer for
  an `iat` more than a minute ahead of the clock. New: `Control::update_record_sets`, a plain
  `updateRecordSets` by another writer.
- Yandex Cloud: `live_yandex_cloud_assumptions` passed against the live API on 2026-12-06 with the
  changes above, and a second probe of the same day is followed too. An SRV, HTTPS or SVCB target
  that the API returns without the trailing dot is read as the canonical absolute name, like a CNAME
  target and an MX exchange (observed for SRV and HTTPS; SVCB by its shared form). TXT data
  `"a""b"`, two quoted strings with nothing between them, read as the value `ab`, as the name
  servers serve them; they were non-canonical data before. A CAA value whose text needs an escaped
  quote is written (`Error::InvalidInput` before); a CAA value with `\` or a byte outside printable
  ASCII still is not.
- `zonewright-mock`: the Yandex Cloud mock follows the second probe of 2026-12-06. `@` as a record
  set name is the zone (now observed); a name outside the zone is `400` with code 9 and the observed
  message (it was code 3); `getRecordSet` answers an uppercase name and a name outside the zone with
  `404` (it was `400`). Refused with the observed messages: `@` as a value of a type that holds a
  name, two TXT elements that spell one value differently, an element of more than 1024 characters,
  a `pageSize` over 1000, a page token that is not a number. Accepted where they were refused:
  `pageSize=0` (the default applies), TXT `"a""b"`, a CAA value with an escaped quote, a quoted
  HTTPS or SVCB `alpn`.
- `zonewright-mock`: the Yandex Cloud mock follows the standard probes of 2026-12-07. An answer
  leaves out the `ttl` of a record set whose TTL is 0, as the API does; a TTL outside 0 to
  2147483647 is refused with the observed `Validation failed` message and field (it was an invented
  text).
- Timeweb Cloud: the record-level operations read and write SRV (it was listed as non-canonical
  data, and `get_rrset`, `set_rrset` and `delete_rrset` answered `Error::UnsupportedRecordType`);
  `Capabilities::record_types` includes it. The live API takes the service and the protocol as
  fields, has no field for the weight and serves 0 (observed on 2026-12-06). So an SRV rrset is
  written at a name that begins with the two labels (`_sip._tcp.<name>`, each beginning with an
  underscore) and only with the weight 0; anything else is `Error::InvalidInput` before any request.
  A record reads as `<priority> 0 <port> <host>.`.
- Timeweb Cloud: `Capabilities::txt_plain_only` is false. `add_txt_value`, `remove_txt_value` and a
  TXT value of `set_rrset` take printable ASCII without `"` and `\`, with no space at either end and
  no two spaces in a row, of any length, where they took plain values only (no space, at most 255
  octets). The live API stores such a value as sent and serves one over 255 octets as several
  strings (observed on 2026-12-06 for values with spaces and of 300 characters); it refuses `"`, `\`
  and text outside ASCII and trims spaces at the ends, so the client refuses those before any
  request with `Error::InvalidInput`.
- Timeweb Cloud: `set_rrset` refuses, with `Error::InvalidInput` and before any request, three kinds
  of record the live API accepts and does not publish (observed on 2026-12-06), all at names whose
  leftmost label begins with an underscore. An A or AAAA rrset at such a name: the record is listed
  and never served, so the write reported success for a record that never appears. An SRV rrset
  whose service belongs to such a name (an owner such as `_sip._tcp._p.example.org`): while such a
  record exists the provider's name servers take no change of the whole zone, the SOA serial stands
  still and nothing written afterwards is served. A CNAME, an MX and a TXT record at such a name are
  served and are written as before. A record of these kinds that another writer made is still read
  by `get_rrset` and deleted by `delete_rrset`, which for the SRV record is what lets the zone be
  published again; `list_rrsets` reports that record in `skipped`.
- Timeweb Cloud: `ProviderDefaultTtl` is `Absent`, where it was `ForNewRecords` (decided by the
  maintainer; design section 13.3, decision 126). The live API gives a record written without a TTL
  600 and lists it with 600 (observed on 2026-12-06), so no read ever reported the provider's
  default, and a `set_rrset` that asked for it succeeded once and was refused on every repeat. What
  changes for an application: the `ttl` setting defaults to 600 (it was `"provider_default"`); a
  missing key and `null` keep working and mean that 600; the stored string `"provider_default"` is
  now `Error::Config` when the client is built and has to be changed to a number or removed; a write
  that passes `RrsetTtl::ProviderDefault` is `Error::InvalidInput` before any request; a write
  without a TTL gives a new rrset the `ttl` setting and keeps the TTL of an existing one, as at
  every provider of this level, and every create now states its TTL instead of leaving it out. The
  records come out the same as before for the default setting: with TTL 600. `ConfigField` for `ttl`
  says `provider_default: false` and the default `600`.
- Timeweb Cloud: the default propagation timeout is 1800 seconds, where it was none in 0.3.1
  (`None`: the application's own default applies): the live tests of 2026-12-06 and 2026-12-07
  waited up to 871 s for the last of the zone's name servers, and the default is at least twice the
  largest wait seen.
- Timeweb Cloud: a create that is answered `404` at a name whose leftmost label begins with an
  underscore is reported as it is (`Rejected`): such a name cannot be made a subdomain (the API
  answers `400` `bad_subdomain_name`, observed on 2026-12-06) and was never seen to need one, so the
  client no longer asks for one there.
- Timeweb Cloud: an SRV record whose service belongs to a name that begins with an underscore is
  deleted through the path of its owner name; the path of the name its service belongs to, which the
  client used, is `404` there (observed on 2026-12-06). For every other SRV record the path is
  unchanged, and a delete answered "not found" through one path is tried through the other.
- Timeweb Cloud: the provider puts a TXT record `v=spf1 include:_spf.timeweb.ru ~all` at every new
  subdomain (observed on 2026-12-06). The client deletes nothing it did not write (decided by the
  maintainer on 2026-12-07, design decision 129): a create at a name that needs a new subdomain
  leaves that record at the name, and an event at level `INFO` (target `zonewright::timeweb_cloud`)
  says that a subdomain was added. An application that wants the TXT rrset of that name to hold only
  its own values removes the provider's value with `remove_txt_value`; a `set_rrset` of the TXT
  rrset at a name that already holds the record replaces the whole rrset, the provider's record
  included. A `set_rrset` or `add_txt_value` that itself adds the subdomain leaves the record beside
  what it wrote, since the record arrives after the read. A DNS-01 challenge name begins with an
  underscore, needs no subdomain and gets no such record. A name that already is a subdomain gets
  none either. A CNAME at a name that needs a new subdomain is created as asked and sits next to
  that TXT record (the API accepts the pair); the client refuses a later write of the CNAME set
  before any request until the application removes the TXT record with `delete_rrset` (or
  `remove_txt_value`).
- Timeweb Cloud: the rustdoc of `TimewebCloud` and `PROVIDERS.md` state what the live API was
  observed to do on 2026-12-06 and what an application has to know: which names need a subdomain,
  the provider's TXT record at a new subdomain and the SPF text its name servers were seen to serve
  at the zone's own name, what `list_rrsets` cannot find, which records the provider accepts and
  does not publish, and that a record written without a TTL gets 600 and reads back with that
  number. `PROVIDERS.md` says what the live runs of 2026-12-06 covered and what they did not.
- `zonewright-mock`: the Timeweb Cloud mock answers as the live API was observed to on 2026-12-06,
  by default. The listing of a domain holds its TXT records of every name and the listing of a name
  its other records (`SubdomainForm::Observed`, new and the default); a create at a name that does
  not begin with an underscore needs a subdomain, `404` `domain_not_found` otherwise
  (`SubdomainRule`, new, with `Control::set_subdomain_rule` in place of
  `Control::set_require_subdomain`, which is removed); a subdomain added through the API gets the
  provider's TXT record (`SUBDOMAIN_SPF`, `Control::set_subdomain_spf`), an existing one is `409`,
  and `DELETE` of a subdomain is served; a record written without `ttl`, by a create or an update,
  has TTL 600 (`Control::set_default_ttl`); `limit` goes up to 500; a TXT value with `"`, `\` or a
  character outside ASCII is `400` `validation_error`; SRV records are held with their fields,
  listed as observed and published (`Record` has the new public fields `port`, `service` and
  `protocol` and the method `owner`; `Control::insert_srv`); error bodies carry the observed codes
  (`not_found`, `domain_not_found`, `dns_record_not_found`, `entity_already_exists`) and a
  `bad_request` carries its message as an array. The earlier answers stay as switches, documented as
  not observed. A test that relied on an earlier default (a create making a subdomain, a record
  without a TTL, one listing with every record, the earlier error texts) has to change or set the
  switch.
- `zonewright-mock`: the Timeweb Cloud mock's listing of a domain also states every SRV record of
  the domain, without its name, as observed on 2026-12-06.
- `zonewright-mock`: the Timeweb Cloud mock also trims spaces at the ends of a TXT value, answers
  the listing of a name that holds TXT records only with an empty list (not `404`), and does not
  publish an A or AAAA record at a name that begins with an underscore and is no subdomain, all as
  observed on 2026-12-06. It refuses an underscore name as a subdomain (`400` `bad_subdomain_name`),
  deletes the records of a subdomain with the subdomain, answers a delete or an update through the
  path of a name that does not exist with `404` `domain_not_found` (an SRV record created through an
  underscore name is reached through its owner name only), and answers the subdomain calls for an
  unknown domain with `404` `entity_not_found`. It does not model the stop of a zone's publication.
- Timeweb Cloud: a listed record that states `data.subdomain` beside an `fqdn` other than the zone
  makes the read or the zone listing that meets it fail with `Error::Protocol`. The provider's
  description, as read on 2026-12-07, makes such a name relative to that `fqdn`; the client read it
  relative to the zone; the live API was not seen to state it. The shapes it was seen to state are
  read as before.
- `zonewright-mock`: the Timeweb Cloud mock's control enums `SubdomainForm`, `ListingScope`,
  `SubdomainRule` and `Addressing` are `#[non_exhaustive]`; a `match` on one outside the crate needs
  a wildcard arm.
- Cloudflare: the client follows what the live API was observed to do on 2026-12-06 (the five live
  tests, which passed, and probes of plain requests).
  - TXT values with a space, a `"`, a `\` or UTF-8 text outside ASCII are written, by `set_rrset`
    and by the TXT value operations, as quoted character-strings with `\"`, `\\` and `\DDD`;
    `Capabilities::txt_plain_only` is now false. Until now `set_rrset` refused a value that needs an
    escape and the value operations took plain values only. Still refused with `Error::InvalidInput`
    before any write, because the provider's handling was not observed: an empty value, a value with
    a control character, and text outside ASCII that is not UTF-8 or is longer than 255 octets.
  - TXT content the API holds without double quotes and with a backslash is read as non-canonical
    data and matches no value of a TXT value operation: the name server served `ab` for `a\b`. It
    was read as the value `a\b`.
  - A write answered `403` is followed by one lookup of the zone by name. When the zone is gone or
    has another identifier, the write ends as `Error::Conflict` (a delete after a new read), as it
    did for `404`; otherwise the `Error::Forbidden` stands. The API answers a records call under the
    identifier of a deleted zone with `403` and code 10000, not `404`. Reads already looked the zone
    up again after any refusal under a cached identifier.
  - No change, now observed: a create without `proxied` is not proxied; `ttl: 1` on a create and on
    a `PATCH`; a `PATCH` with the type and one field leaves the rest; SRV, CAA and TLSA from `data`;
    a delete of a record that is gone is answered `404`; listings of 110 records in two pages; the
    rate limit, `429` with `retry-after: 300` and an empty body, ends a call at once with
    `Error::RateLimited` and that wait.
  - New live tests `live_cloudflare_read_only`, `live_cloudflare_probes` and
    `live_cloudflare_assumptions`; the two existing ones ask the zone's name servers.
- Porkbun: TXT values with a space, a `;`, a `"`, a `\`, UTF-8 text outside ASCII, spaces at either
  end and more than 255 octets are written, by `set_rrset` and by the TXT value operations, as
  quoted character-strings of at most 255 octets with `\"`, `\\` and `\DDD`;
  `Capabilities::txt_plain_only` is now false. Until now both levels took plain values only and
  wrote them unquoted. The live API stores content as sent and its name servers read quoted content
  by zone-file rules; unquoted content is one string whose backslashes are escapes and whose end
  spaces are dropped (observed on 2026-12-07). TXT content is read by those rules in both forms, so
  a record another tool wrote compares by its value, and a value the client wrote unquoted before
  reads as the same value and is not written again. Still refused with `Error::InvalidInput` before
  any write, because the provider's handling was not observed: an empty value, a value with a
  control character, and text outside ASCII that is not UTF-8. Unquoted content with a backslash
  used to read as the value with the backslash; it now reads as what the name servers serve (`a\b`
  as `ab`). The live tests follow the standard procedure of `TESTING_PROVIDERS.md`: the new
  `live_porkbun_record_round_trip`, and `porkbun_live_assumptions`, renamed
  `live_porkbun_assumptions`, covers every writable type and asks the name servers after every write
  and removal.
- `zonewright-mock`: the Porkbun mock follows the same observations: TXT content without double
  quotes is stored without the spaces at its ends and published as one string whose backslashes are
  escapes; quoted content is published by zone-file rules. `Control::txt_values` gives each record's
  value as served instead of its `content`.
- `zonewright-mock`: the Cloudflare mock follows the same observations. TXT content without double
  quotes is accepted and stored as sent (it was refused), and published as one string without its
  backslashes; quoted content is stored in the API's normal form (`"\065BC"` as `"ABC"`, raw UTF-8
  as `\DDD` escapes). A record path under an unknown zone identifier answers `403` with code 10000
  (it was `404` with code 7003; `Control::set_unknown_zone_not_found` brings the `404` back). A page
  past the end of a listing states `total_count` 0 and `total_pages` 1. New: `Control::remove_zone`.
  It also follows a probe of 2026-12-07: TXT content without quotes is stored without spaces at its
  ends; a quoted string of more than 255 octets is stored as strings of 255 and the rest (it was
  refused); empty TXT content answers code 9007 and a TTL outside 60 to 86400 code 9021 (both were
  9000); a `ttl` of 0, or none in a create, is stored as 1 (automatic; a create without `ttl` was
  refused).
- Yandex 360: the client follows what the live API was observed to do on 2026-12-06 (the live tests
  against a delegated domain, a probe of plain requests, and the domain's name servers). The
  observations are recorded in the code and in section 13.4 of the design (items 17, 21 and 27).
- Yandex 360: `Capabilities::txt_plain_only` is false. `add_txt_value`, `remove_txt_value` and a TXT
  `set_rrset` take a value with spaces inside, semicolons, quotes, backslashes and text outside
  ASCII: the API takes the text itself, its name servers serve it octet for octet, and the client
  reads the escaped form the listing states (`\"`, `\\`, `\DDD`). Refused with `InvalidInput` before
  any request: white space at the start or the end of a value (the API removes it), a value that
  ends with a double quote (the listing does not state it back whole), an empty value, a value
  longer than 255 octets (the API refused 300 characters), a control character, and octets that are
  not UTF-8. Until now only plain values were written, and text that starts with a quote was read as
  quoted zone-file text; a listed text that is not in the escaped form is now non-canonical data.
- Yandex 360: the record-level operations read and write NS (it was reported as a skipped set), in
  the field `target`, which the live API accepted; `Capabilities::record_types` lists it. The NS set
  at the zone's own name is not written (design section 3.4).
- Yandex 360: a CAA value is sent without quotes around it, the form the live API accepted, listed
  and served; the documentation describes the value as enclosed in quotes, and the client sent the
  quotes until now. A value listed without quotes is read as the property value itself.
- Yandex 360: CAA writes follow what the live API was observed to take on 2026-12-07. A tag other
  than `issue`, `issuewild` and `iodef`, and a value with a space (`ca.example.net; account=1`), are
  refused with `InvalidInput` before any request; the API refused them (`tag invalid`,
  `value invalid`), and a set with several new values could be left half written. A TTL change of a
  CAA rrset is no longer refused: the edit restates the record's `flag`, `tag` and `value`, which
  the API takes, while its documentation lists no CAA fields for the edit. A CAA record listed with
  a quote or a backslash in its value (another writer's) cannot be given another TTL, as a TXT
  record whose text cannot be decoded.
- Yandex 360: record names in a listing are relative to the domain, always. A record whose stated
  name ends with the domain's own name (`www.example.org` in `example.org`) is the name below the
  domain (`www.example.org.example.org.`); the client no longer answers `Error::Protocol` or skips
  the record when nothing else in the listing shows the relative form.
- Yandex 360: the accepted TTL range is 0 to 2147483647 (it was 60 to 86400, the client's own
  guess), for a requested TTL and for the `ttl` setting, as `Capabilities::ttl` and the field's
  metadata state. The API has no default TTL: it refuses a create without one.
- Yandex 360: `ProviderMeta::default_propagation_timeout` is 1200 seconds (it was unset, so 300
  applied). The domain's name servers served a new rrset after 123 and 190 seconds in two runs and
  not within 300 in a third; on 2026-12-07 a change took up to 562 seconds to reach both, and
  deleted records were still served about 9 minutes after their delete.
- Yandex 360: a record listing asks for 1000 records a page (it asked for 50). A listing whose pages
  repeat a record, or hold another number of records than they state, is read again, three times in
  all, and is then `Error::Protocol`; it was an error at the first disagreement.
- Yandex 360: a create the API refuses with `400` is followed by a new read of the name, because the
  API answers a record that exists already exactly as it answers an invalid one. When the value is
  at the name (another writer created it after the client's read), the operation counts as done;
  otherwise the refusal is returned as before.
- Yandex 360: a TTL change of a TXT rrset (`set_rrset` with a TTL some record of the set does not
  have) no longer alters a value with a quote, a backslash or text outside ASCII. The edit sent the
  text as the listing states it, escaped, and the API takes the text as it is, so `in"ner` was
  stored as `in\"ner` and the call reported `Replaced`. The edit now sends the value itself, as a
  create does. A TXT record whose listed text the client cannot decode (a value that ends with a
  double quote) cannot be given another TTL: the write is `InvalidInput` before any request. A live
  run of 2026-12-06 changed the TTL of such a set by edits carrying the decoded values; the set read
  back equal and was served so (`yandex_360/records.rs`).
- `zonewright-mock`: the Yandex 360 mock answers as the live API was observed to on 2026-12-06; its
  module documentation says what is observed and what is still invented. Names are relative and
  stored in lower case, `@` in listings, a trailing dot refused; a TXT text is trimmed of spaces at
  its ends, listed escaped and refused over 255 octets; a CNAME, NS or MX host name without a
  trailing dot is stored with one; NS takes `target`; a CAA value is stored without quotes and
  published quoted; `ttl` is required, 0 to 2147483647; a duplicate create is refused; the record
  listing gives 10 a page by default; error bodies carry the API's codes (3, 5, 7, 16), a request
  identifier and the observed messages. From the probes of 2026-12-07: a CAA tag other than `issue`,
  `issuewild` and `iodef` is `tag invalid`, a CAA value with a space `value invalid`, a quoted CAA
  value keeps its quotes and is listed escaped; an edit of a CAA record takes its three fields
  (`flag invalid` without them); a `ttl` of digits in a string is taken, a fraction refused and one
  above 2147483647 answered `500` with code 13; `@` in a host name is the root; host names and AAAA
  addresses are stored in lower case; a domain with a trailing dot in the path is
  `domain is not valid`. `yandex_360::NameForm` and `Control::set_name_form` are removed: the mock
  lists names in the one form the API has. A test that relied on an earlier default (quoted CAA
  values, an NS create being refused, 50 records a page, the earlier error texts, a `code` equal to
  the HTTP status, a CAA edit being refused) has to change.
- nic.ru: `Capabilities::txt_plain_only` is false. `add_txt_value`, `remove_txt_value` and a TXT
  `set_rrset` take a value with spaces, `;`, `"`, `\` and text outside ASCII, which they refused
  with `Error::InvalidInput` before. The live API takes the text of each `string` element literally,
  lists it as sent and serves it so (observed on 2026-12-07 with plain requests); the client writes
  a value's text XML-escaped, a value over 255 octets in strings of at most 255 cut between
  characters, and the value operations now cut a value as the record level does. Still refused
  before any request: an empty value, one with a space at either end, octets that are not valid
  UTF-8 and control characters (not observed, or not expressible in the API's XML).
- nic.ru: a TXT value with two spaces in a row is refused before any request, at both levels: the
  API merges them into one (observed on 2026-12-07), so the value would not read back as written.
- nic.ru: `@` inside a listed value is read as the zone itself. The API lists a CNAME, MX, PTR or
  DNAME target that is the zone itself as `@` (observed on 2026-12-07); such a set read as
  non-canonical data, did not read back as written and could not be deleted with `Expect::Matches`.
- nic.ru: an SRV rrset is written only at `_service._protocol` or `name._service._protocol` below
  the zone; another name is `Error::InvalidInput` before any write. The API refuses other names with
  code 4315 (observed on 2026-12-07).
- `zonewright-mock`: the nic.ru mock takes a TXT string of any length (one of 300 octets was
  accepted by the live API), where it refused one over 255 octets, and publishes each string as the
  octets of its text, in pieces of at most 255. It follows what the live API was observed to do on
  2026-12-07: TXT white space is changed as the API changes it, an empty TXT string is refused
  (`409`, code 4305), a target that is the zone itself is stored as `@`, a DNAME target inside the
  zone is checked at the commit as an NS target is, and an SRV name outside the two forms is refused
  (`409`, code 4315).

### Fixed

- Gcore, EdgeCenter: a TXT value operation whose write ends in an error that may have been applied
  (a `5xx`, a lost answer) is settled by a new read: an add is reported done when the value is
  published, a removal when the value or the rrset is gone; otherwise the error stands as before. At
  Gcore on 2026-12-07 one of two simultaneous creates of one TXT rrset was answered `500` while the
  rrset held the value, and the client reported a failure for a value that was present. The rule is
  the client's own, so EdgeCenter, which shares the code, follows it too.

- Porkbun: two writers adding the same TXT value at once both succeed. The live API refuses a create
  of a record that exists with `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, not with the
  documented `DUPLICATE_RECORD` (observed on 2026-12-07), and the client returned that refusal as
  `Error::Rejected`. A refused create with either code is now followed by a read: when the value is
  there, `add_txt_value` succeeds (it returned `Error::Conflict` for `DUPLICATE_RECORD`); at the
  record level the result is `Error::Conflict`, as before for `DUPLICATE_RECORD`. The mock refuses
  an identical record with the observed code.
- Porkbun: the provider's rate limit is recognized. The live API's proxy answers 503 with an HTML
  page and no `Retry-After` after a few requests a second (8 in about 2 seconds; observed on
  2026-12-07), not the documented 429 with `RATE_LIMIT_EXCEEDED`. Such an answer is now a rate-limit
  answer: a read or a delete is repeated after the back-off as before, and a create or an edit ends
  as `Error::RateLimited` without a wait instead of `Error::Transient`.
- `zonewright-mock`: the Porkbun mock stores AAAA, CNAME, MX and TLSA `content` in lower case and
  answers `API_ACCESS_DISABLED` without an `account` member, as the live API was observed to do on
  2026-12-07.
- DigitalOcean: CAA records with the tag `issue` or `issuewild` can be written. The live API refuses
  the bare domain name the client sent (`422`, "Data needs to be a FQDN with issue or issuewild";
  observed on 2026-12-06), so every `set_rrset` with such a value returned `Error::Rejected`. The
  client now sends the CA's domain name with a final dot and removes one final dot when it reads
  such a record, so the value in an rrset stays the one RFC 8659 defines (`letsencrypt.org`). An
  `issue` or `issuewild` value that is not a domain name, or that ends with a dot, is
  `Error::InvalidInput` before any request, as an empty value, `;` and a value with parameters
  already were. `iodef` values are sent as before.
- DigitalOcean: a change of the TTL of an MX rrset no longer fails. The update carried the type and
  the TTL alone, and the live API answered `422`, "Data needs to end with a dot (.)" (observed on
  2026-12-06; the same update of A and SRV records was accepted). An update of a CNAME, MX, NS or
  CAA record now states the record's value again, in the form a create sends.
- `zonewright-mock`: the DigitalOcean mock refuses what the live API was observed to refuse: an MX
  record whose `data` does not end with a dot, in a create and in an update (it keeps the `data`
  without the final dot, so an update without `data` is refused), and a CAA record with the tag
  `issue` or `issuewild` whose `data` does not end with a dot. It keeps that `data` without the dot
  and answers it so, the form a probe of plain requests observed;
  `Control::set_caa_domain_without_dot(false)` keeps it as sent, with the dot. An update without
  `data` is not refused for such a record (that refusal was observed for MX only). What it publishes
  for such a CAA record is the value without the dot.
- VK Cloud: the user name, an e-mail address, could appear in an error: an identity service that
  quoted it back put it into `Error::detail`. The client now registers it for redaction, as Beget,
  reg.ru and nic.ru register their login; a very short user name can therefore also remove matching
  fragments of unrelated text from an error.
- Selectel v2: the user name could appear in an error in the same way, and is now registered for
  redaction too, with the same effect for a very short user name.
- Cloudflare: a write answered with a 2xx status whose body is not the envelope with `success: true`
  (no envelope, no `success` flag, a body that is not JSON) was reported as done. Such a create,
  update or delete now ends with `Error::Protocol` and `maybe_applied: true`, as the listing already
  refused such an answer. The schema makes `success` required; such an answer was never observed.
- reg.ru: an add the API does not store is no longer reported as done. The live API answers
  `success` and stores nothing for a TXT text that differs from a text of the same name only in the
  case of letters (observed on 2026-12-06). `add_txt_value` reported `Created` or `Appended` for
  such a value and `set_rrset` reported `Created` or `Replaced`. Now `add_txt_value` reads the zone
  after the add and returns `Error::Rejected`, which says that the other value has to be removed
  first, and `set_rrset` refuses such a set before any write.
- reg.ru: a removal that took another record of the same name and type and left the one it named is
  reported as that loss. The client returned `Error::Protocol` with `maybe_applied` false ("still in
  the zone"), which says that nothing changed; now the check for lost records runs first and returns
  `Error::Protocol` with `maybe_applied` true, at the record level and in `remove_txt_value`. No
  such removal was observed.
- reg.ru: a write the API answers with an error code is no longer `maybe_applied`. Every answer of
  the API has the status 200, which the transport takes as a write that may have been applied, so a
  refused add (`SERVICE_INVALID`, `TEXT_TOOLONG`, `MAILHOST_INVALID`, ...) and a removal answered
  `RR_NOT_FOUND` were reported as possibly applied. Such an answer stored nothing in every case
  observed (2026-12-06 and 2026-12-07); an answer whose code says the outcome is unknown
  (`SERVICE_UNAVAILABLE`, `INTERNAL_ERROR`) still is `maybe_applied`.
- reg.ru: an add whose answer is lost after the API applied it is reported as done. An add that
  ended in a timeout, a dropped connection or a 5xx answer returned `Error::Transient` with
  `maybe_applied`, also when the record had been stored (a `zone/add_cname` of the live API got no
  answer within 30 s and was stored, 2026-12-07). Now the client reads the zone after such an error,
  in `add_txt_value` and in the creates of `set_rrset`: a record listed with the value asked for is
  the add done; otherwise the error stands.
- nic.ru: a commit the provider refuses because of what is staged no longer blocks the zone. The
  live API accepts an NS record whose target is a name inside the zone without an address record
  there when it is staged, and refuses every commit of the zone while it is staged (`409`, error
  code 4019; observed on 2026-12-06). The client sent the commit three times, returned
  `Error::Transient` and left the record staged; every later operation in the zone began with the
  same three refused commits and failed the same way, so nothing could be written or deleted until a
  rollback by hand. Now a commit answered with a client-error status and a `fail` document with an
  error code is not repeated. The client rolls its staged changes back with one request and returns
  the provider's refusal as `Error::Rejected` with the status, the code and `maybe_applied: false`:
  the zone is as it was before the operation. The same holds for staged changes an earlier operation
  of the process left behind: the next operation, read or write, rolls them back and returns the
  refusal, and the one after it finds a clean zone. If the rollback fails as well, the error is
  `Error::Transient` and names both failures; the next operation in the zone sends the rollback
  again, never the commit. The rollback is sent only for staged changes that are certainly the
  client's own: when an earlier attempt to commit them ended without a known outcome, in the same
  operation or in the one that left them staged, what is staged may be another writer's, nothing is
  rolled back, and the error is an `Error::Rejected` that says so; the zone is then refused until
  its staged changes are committed or rolled back by hand. A commit that fails with a 5xx, a rate
  limit or no answer is repeated and reported as before.
- nic.ru: staged changes that may be another writer's are no longer rolled back by a later
  operation. When every attempt of a rollback failed and the zone still showed staged changes, the
  next operation in the zone sent the rollback again, also when one of the failed attempts had ended
  without an answer: that attempt may have been applied, and the changes staged afterwards may be
  another writer's. The next operation now repeats a rollback only when every earlier attempt was
  refused by its answer or never sent; otherwise it refuses the zone (`Error::Rejected`) until the
  staged changes are committed or rolled back by hand. A rollback that fails three times with a 5xx
  or without an answer therefore leaves the zone to a person where the next operation used to retry.
- nic.ru: a 3xx in answer to an edit, a commit or a rollback counted as a certain refusal. It is an
  unknown outcome, as the transport treats it: the zone is listed again before the client decides
  what is staged.
- nic.ru: a record whose value names a host inside the zone read back as non-canonical data. The
  live API lists such a name relative to the zone, without the trailing dot, whatever form it was
  sent in (observed on 2026-12-06 for NS, CNAME and MX, staged and committed alike), and the client
  did not interpret a name without the trailing dot. A set with such a member therefore never
  compared equal to what was written: `get_rrset` returned other data than `set_rrset` had stored, a
  repeated `set_rrset` was not `Unchanged`, and `Expect::Matches` with the written set failed. A
  name listed without the trailing dot now reads as the absolute name below the zone, for NS, CNAME,
  MX and, by the same rule, SRV, PTR, DNAME and SOA. `@` inside a value, which was not observed, is
  still non-canonical data.
- `zonewright-mock`: the nic.ru mock refuses the commit of a zone whose staged records include an NS
  record with a target inside the zone that has no A or AAAA record there, with status `409` and
  code 4019 as observed, and stores and lists a name inside the zone in a record's value relative to
  the zone, as the live API does (`Record::strings` of such a record holds `mail`, not
  `mail.example.org.`). A test that staged such an NS record and expected its commit to succeed has
  to add the address record first.
- Timeweb Cloud: a zone with a record at a subdomain could not be read. The live API states such a
  record without `data.subdomain` and with its full name in a `fqdn` field the description does not
  have (observed on 2026-12-06); the client refused the whole listing with `Protocol`, and with it
  every read and write of the zone. The record is now placed at the name it states.
- Timeweb Cloud: a record could not be created at a name that is not a subdomain of the domain yet.
  The live API answers such a create with `404` (observed on 2026-12-06 for A and AAAA); the client
  now adds the subdomain, as the API's description requires, and sends the create once more. An
  added subdomain stays in the account when its last record is deleted.
- `zonewright-mock`: the Timeweb Cloud mock can answer in that shape (`SubdomainForm::OwnFqdn`, a
  new variant of a public enum) and serves the call that adds a subdomain.
- Timeweb Cloud: `get_rrset` and the record-level writes did not see a record of a type other than
  TXT at a name that is not a subdomain of the domain, such as a CNAME at `_acme-challenge.www`: the
  live API lists such a record only in the listing of its own name, and a name that begins with an
  underscore takes records without being a subdomain (observed on 2026-12-06). A read answered
  "nothing there", and a write could put a second record beside it. They now ask the listing of the
  name itself. `list_rrsets` still cannot find such a record, since the API offers no list of these
  names; `PROVIDERS.md` and the rustdoc of `TimewebCloud` say so.
- Timeweb Cloud: an SRV record was placed at the name its service belongs to. The live API lists it
  there, and at its owner name with the same identifier (observed on 2026-12-06); it is now at
  `<service>.<protocol>.<name>` in both, once. The zone's own listing states every SRV record as
  well, without its name (observed the same day): that entry is the same record when another listing
  of the read places it, and otherwise the record is at no name. `list_rrsets` asks the listing of
  the service at the zone itself for such a record, shows it when it is there, and reports it in
  `skipped` (`UnsupportedName`, under the zone's name) when it is not, which is the case of a
  service that belongs to a name that is no subdomain; `get_rrset` of its name finds it.
- Timeweb Cloud: a TXT record whose name relative to the zone ends with the zone's own name
  (`a.example.org.example.org`) was not placed (`Error::Protocol` on a read, `skipped` in a zone
  listing) unless another record settled the form. The zone's listing states the zone in `fqdn`
  beside such a name (observed on 2026-12-06), which settles it.
- Timeweb Cloud: an update that keeps a record's TTL sent no `ttl` when the TTL as listed was one
  the model cannot hold, and the live API resets a TTL an update does not state to 600 (observed on
  2026-12-06). Every such update now sends the number exactly as listed.
- Timeweb Cloud: a `409` to the call that adds a subdomain (observed on 2026-12-06 for a subdomain
  that exists) was the operation's error; the client now goes on to the create.
- Selectel v2: a TXT value whose zone-file text needs a backslash escape could not be written: a
  value with `"`, `\` or a byte outside printable ASCII (text outside ASCII, for example) was
  refused by `set_rrset` with `Error::InvalidInput` ("the provider's encoding of this record data is
  not established") and by `add_txt_value` as not plain. The live API accepts content with `\"`,
  `\\` and `\DDD` and its name servers serve the bytes it denotes (observed on 2026-12-06), so both
  levels now write such a value, read it back equal and remove it. Content another writer stored as
  raw UTF-8 inside quotes, or as one quoted string longer than 255 octets, reads as the same value
  the client writes with `\DDD` escapes and split into strings of 255 octets. A CAA value that needs
  an escape is written as well: the API accepted and served one with `\"` inside. A name inside a
  value that needs an escape is still refused before any request: none was observed.
- Inspector, discovery from the root: on a network that redirects DNS to a resolver of its own, and
  where that resolver serves local data with the AA flag (unbound `local-data`, a split-horizon
  zone), `discover`, `discover_zone_of` and `resolve` returned that local data as if the root had
  led to it, with `NsSource::Iterative`. A server asked as a root is now held to what a root server
  answers with authority: the root and the top-level names, the names under `root-servers.net`, and
  NXDOMAIN with the root's SOA for a top-level domain that does not exist. Any other authoritative
  answer from it, such as records of `mail.example.org`, is not taken; when no root hint gives a
  usable answer the discovery fails with `DiscoveryFailure::RootUnreachable`, as the documentation
  promised, and the failure is remembered under `root_unreachable_ttl` like any other at the root.
  The detail names the kind `authoritative_below_a_top_level_domain`. A test stand that gave a stub
  answering every zone with authority as the root hint now gets `RootUnreachable` too: such a stub
  belongs in `NsDiscovery::Static`.
- Inspector: `discover_zone_of` (and a link of `resolve`) could fail with
  `DiscoveryFailure::NotDelegated`, which is not retryable, when the servers that named the zone of
  the name then answered with authority that it has no NS set. That is servers contradicting
  themselves, not a statement about the name: the cause is now `Other`, retryable, as the
  documentation said.
- Inspector: a Teredo address (`2001::/32`) whose flags are 0 and whose obfuscated port is `0x5efe`
  could be refused as a name server address: the ISATAP rule read its last 32 bits, the client
  address stored inverted, as an IPv4 address, so a public client address whose inverted form is
  private or loopback was refused (`AddressRefusal::Private`, `Loopback`). A Teredo address now gets
  only the Teredo rules, for its server address and its de-obfuscated client address.
- nic.ru: an edit, commit or rollback that the transport reports as certainly not applied (a
  connection that could not be made, a refused certificate, a `401` to a cached token) counted as an
  unknown outcome unless its error was of a few kinds. An edit so failed made the client list the
  zone and could commit another writer's staged change as its own; a commit attempt so failed before
  the provider's stated refusal left the zone refused until a person settled it, with an error
  saying that something may have been applied. The transport's record is now the whole rule: such a
  request is a certain refusal, the mark is cleared without a listing, and a refused commit after it
  is rolled back.
- nic.ru: a record listing whose `zone` element does not state `has-changes` was read as a zone
  without staged changes. It is now `Error::Protocol`, as a zone listing without it already was.
- nic.ru: `check` warned about staged changes of this process left by a commit of unknown outcome
  that the next operation would roll them back if the provider refused them; nothing is rolled back
  under such a mark. The warning now says that the zone is then refused until its staged changes are
  committed or rolled back by hand.
- `zonewright-mock`: the nic.ru mock's `lose_commit_answers` and `lose_rollback_answers` committed
  or rolled back every zone of the mock; they now act on the zone the request names.
- The ignored live tests of nic.ru named a local script in their messages; they now say what has to
  be done (discard the staged changes in the provider's control panel or with the API's rollback).
- Yandex Cloud: a record set that `getRecordSet` returns under a name without the trailing dot that
  ends with the zone's name (`www.example.org` in the zone `example.org.`) is `Error::Protocol`, as
  the record listing already skipped it. The read took it for the set asked for, and a write over it
  sent that name back, which the API takes as relative to the zone. The API was never seen to answer
  so: every name it returned was absolute with the trailing dot.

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
