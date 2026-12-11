# zonewright design: Public API

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 2. Public API

Everything below is re-exported from the crate root unless a module path is shown. Names and records
are also reachable through the public modules `name` and `record`; the provider clients and their
configuration types live in `providers::<id>`; `dns01` (section 7) and `inspector` (section 8,
feature `inspector`) are modules too.

### 2.1 Names

One type represents zone names and the owner names of rrsets. Names inside RDATA have a second, more
permissive type, introduced at the end of this section.

- `DomainName`, `NameError` — `src/name.rs`.

Not stated in the rustdoc:

- `DomainName` serializes as the canonical string with the trailing dot and deserializes through
  `parse`. Its `Display` is the same string; `Debug` prints `DomainName("www.example.org.")`.
- `NameError` is `#[non_exhaustive]`.

Parsing rules, in order:

1. `"."` is the root.
2. The input is not trimmed. An ASCII character other than a letter, a digit, `-`, `_`, `*` and `.`
   is `BadCharacter` before any other processing, so leading or trailing whitespace is
   `BadCharacter`; callers trim where their source needs it. One trailing dot is removed if present;
   an empty remainder is `Empty`. A name with and without the trailing dot parses to the same value:
   every `DomainName` is absolute. Relative names enter only through `from_relative`.
3. All input goes through the same IDNA processing (`idna::domain_to_ascii`: UTS 46 without the STD3
   ASCII restrictions). ASCII is lowercased, U-labels become A-labels, and a label that starts with
   `xn--` must be valid Punycode whether or not the rest of the name is ASCII. Failure is `Idna`.
   Underscore and `*` pass this step (checked against `idna` 1.1.0) and are judged by rules 5 and 6.
4. Length: at most 253 octets without the trailing dot; each label 1 to 63 octets.
5. Label alphabet: `a`–`z`, `0`–`9`, `-`, `_`. A label does not start or end with `-`. Underscore is
   allowed in any position (`_acme-challenge`, `_dmarc`, `_25._tcp`).
6. `*` is accepted only as the whole leftmost label (`*.example.org.`).

Names that DNS allows but these rules reject (labels with other octets, such as the `/` of RFC 2317
delegations, or a label with a leading hyphen) cannot be owner or zone names in this crate. Names
inside RDATA are a different matter: there the crate has to carry whatever a zone contains, such as
an SOA mailbox `first\.last.example.org.` or a CNAME target with unusual labels. They have their own
type with a permissive grammar, `TargetName`.

There is no separate zone type. Functions that take a zone reject the root and wildcard names with
`Error::InvalidInput`. `Ord` is byte order of the canonical string, not DNSSEC canonical order; it
exists so names can be map keys and sorted deterministically.

- `TargetName` — `src/name.rs`, with `From<DomainName>` and `From<&DomainName>`.

Not stated in the rustdoc: `Display`, `Debug`, `FromStr`, `Serialize` and `Deserialize` behave as
for `DomainName`; `Debug` prints `TargetName("…")`.

`TargetName` accepts labels of 1 to 63 arbitrary octets and names of at most 255 octets in wire
form. `TargetName::from_wire` reads exactly one uncompressed name and says what is wrong with
anything else: `Truncated`, `BadLabelType` (a compression pointer or a reserved label type),
`TrailingData`, `TooLong`, and `Empty` for no input. Its canonical text and the one rule that serves
both wire data and provider text are in section 4.2. A `DomainName` is always a valid `TargetName`;
the reverse conversion can fail.

### 2.2 Record model

- `RecordType` — `src/record/rtype.rs`: the constants `A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`,
  `MX`, `TXT`, `SRV`, `DNAME`, `DS`, `CAA`, `TLSA`, `SSHFP`, `SVCB`, `HTTPS` and the pseudo-types
  `ALIAS`, `ANAME`; `from_code` and `code`; `FromStr`, `Display`, `Debug`, `Serialize`,
  `Deserialize`.

Not stated in the rustdoc: `RecordType` serializes as its `Display` form and deserializes through
`FromStr`.

The crate carries the complete mnemonic table of the IANA "Resource Record (RR) TYPEs" registry as
of the release, as a hand-maintained table (`MNEMONICS` in `record/rtype.rs`) with the registry's
date and source recorded next to it; the `RecordType` constants are only the types that also have a
canonical form (section 4.3). `Display` prints the registry mnemonic for a registered code and
`TYPE<code>` (RFC 3597) for any other. One departure: code 255, which the registry spells `*`, is
printed as `ANY`; both `ANY` and `*` are accepted on input. `FromStr` is case-insensitive and
accepts the registry mnemonics, the two pseudo-type names and `TYPE<code>`; `TYPE1` and `A` are the
same value. Any other string is an error: a typo is not a new type. A code the registry does not
know yet is always expressible as `TYPE<code>`. Refreshing the table changes how a code is printed
and parsed, not which values exist.

A provider can still report a type under a name that is neither in the registry nor one of the
pseudo-types (a product-specific record kind). Such an rrset cannot be a `RrSet`; a listing reports
it separately instead of dropping it (`ZoneListing::skipped`, section 2.6).

Code 0, OPT (41) and the range 128 ..= 255 that RFC 6895 section 3.1 reserves for query and meta
types (TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, ANY and future ones) are representable but rejected by
every operation with `Error::InvalidInput`.

- `Ttl`, `RrsetTtl` — `src/record/ttl.rs`.

Not stated in the rustdoc: `Ttl` serializes as an integer number of seconds.

TTL is an integer type, not `Duration`: a DNS TTL has no sub-second part and a 31-bit range, and a
`Duration` field would admit values that cannot be sent. The conversions keep `std::time` available
at the boundary (decision 7). `RrsetTtl` adds the one thing a number cannot say: that the rrset has
no TTL of its own and the provider's default applies. It is a separate type so that `Ttl` stays the
number everywhere else (inspector answers, `TtlSupport` bounds), and no number is reserved to mean
"default" (`0` and `1` are valid TTLs).

- `RecordData` — `src/record/data.rs`.
- `RrSet` — `src/record/rrset.rs`.
- `RecordError` — `src/record/mod.rs`.

Not stated in the rustdoc: `RecordData` has no `Deserialize`, because the type is needed to parse
it. `Display` is the text, `Debug` prints `RecordData("…")` or `RecordData(raw "…")`.

`RecordError::Syntax::detail` describes the position and kind of the problem and never quotes the
input.

`RecordData` does not know its type; the rrset does. `RrSet::new` therefore validates each canonical
member against the set's type: it parses the member's text with `RecordData::parse(rtype, …)` and
requires the identical text, otherwise `Syntax`. That rejects MX data in an A set and data that is
canonical for another type only. Non-canonical members are taken as they are.

Equality and hashing of `RecordData` use the text and the canonical flag. Deserialization restores
exactly what was serialized: a `{ "raw": … }` member stays non-canonical and is never parsed,
because a client may keep text the strict parser accepts as non-canonical where its provider's
reading of that text is not established (section 4.9). A non-canonical value never equals a
canonical one, also when their texts are equal. Deserializing a set with `raw` members is the only
public way to obtain non-canonical data; it exists so that a listed set survives a round trip
through an application's storage. Section 4.9 limits what a write accepts.

`RrSet::ttl()` is `Option<RrsetTtl>`, with one meaning for reads and writes:

- `Some(Explicit(n))`: a TTL of `n` seconds. In a write, a request for `n`.
- `Some(ProviderDefault)`: the rrset has no TTL of its own; the provider's default applies. In a
  write, a request for that, refused where `Capabilities::provider_default_ttl` does not allow it
  (section 3.6).
- `None`: no TTL is stated. In a set read, the read cannot tell (an answer without the field, a
  value outside the model's range). In a write, nothing is requested: an existing rrset keeps its
  TTL and a new one gets the client's `ttl` setting (section 3.6).

So a set read from a provider and written back unchanged keeps its TTL in every case: a number stays
that number, the provider's default stays the default and never acquires a number, and an unstated
TTL is left as the provider has it.

`RrSet == RrSet` compares name, type, members, TTL and reading of TXT data; `same_records` compares
name, type and members. `RrSet::new` does not check DNS rules that span rrsets (CNAME next to other
data, records at the apex); the provider is the judge of those.

- `CharacterStrings`, `TxtBoundaries` — `src/record/strings.rs` (section 4.4; decision 138).

A TXT record has two readings. The joined one, `TxtBoundaries::Joined`, is the default of every
operation and of every constructor that existed in 0.4 (`Txt`, `RecordData::parse`,
`RecordData::from_wire`): the record is its joined octets, written in 255-octet strings. The kept
one, `TxtBoundaries::Kept`, is asked for explicitly: the record is its character-strings,
`CharacterStrings` (at least one string, each of 0 to 255 octets, at most 65535 octets of RDATA;
`new`, `from_txt`, `strings`, `joined`, `is_default_split`, `parse`, `to_data`, `from_data`).
Canonical TXT text spells its strings exactly as the wire form holds them, so the text of every
joined value is unchanged and a value of the kept reading has other cuts only where it was built or
read in that reading.

An rrset states its reading: `RrSet::txt_boundaries()` is `Kept` for a set built with
`RrSet::new_txt_kept(name, ttl, records)`, turned with `with_txt_boundaries`, or read in the kept
reading, and `Joined` for every other set and every other type. `RrSet::new` of TXT refuses a
canonical member whose strings are not the default split (`RecordError::KeptStringsInJoinedSet`).
Serde adds `"txt_boundaries": "kept"` for a kept set only, so a joined set serializes exactly as in
0.4; a stored set may state `"joined"`.

### 2.3 Typed records

Typed views exist for the types named in decision 9, and for TXT. Each converts to and from
`RecordData` in the canonical form of section 4. They are plain data: the fields of MX, SRV, CAA and
TLSA are fixed by their RFCs, so these structs are exhaustive.

- `Txt` — `src/record/txt.rs`.
- `Mx` — `src/record/mx.rs`.
- `Srv` — `src/record/srv.rs`.
- `Caa` — `src/record/caa.rs`.
- `Tlsa` — `src/record/tlsa.rs`.
- `Svcb`, `SvcParam` — `src/record/svcb.rs`.
- `Soa`, and the fields of a zone's SOA for `get_soa` and `update_soa`, `SoaFields` (each field
  optional, the TTL of the SOA rrset among them) and `SoaField` — `src/record/soa.rs` (section 3.10;
  decisions 140 and 144).
- `Sshfp` — `src/record/sshfp.rs` (decision 144).
- `Ds` — `src/record/ds.rs` (section 4.10, decision 146).

Each has `to_data` and `from_data`. `SvcParam` is `#[non_exhaustive]`. `Soa`, `SoaFields`,
`SoaField`, `Sshfp` and `Ds` are exhaustive, like the other typed records: RFC 1035, RFC 4255 and
RFC 4034 fix their fields. `Sshfp` and `Ds` check neither the length of the fingerprint or digest
against its type nor the numbers, as `Tlsa`.

`to_data` fails only for field values that have no valid encoding (a CAA tag with a character that
is not an ASCII letter or digit, duplicate SVCB parameter keys, data too long). `from_data` fails
with `NotCanonical` for raw provider text and with `Syntax` when the text is not valid RDATA of the
struct's type. Because `RecordData` carries no type, data of another type whose text happens to
parse is accepted; taking the data from an `RrSet` of the right type is what makes the conversion
meaningful. `Svcb::to_data` produces data valid for both `RecordType::SVCB` and `RecordType::HTTPS`.

### 2.4 Provider identifiers

- `ProviderId`, `UnknownProviderId` — `src/id.rs`.

`as_str` and `parse` are hand-written `match` expressions over this table and are the only place the
strings exist. The serde impls call them; no derive with rename rules is used, because a derived
spelling can drift from a persisted one without a compile error.

| Variant        | String          | Cargo feature   |
| -------------- | --------------- | --------------- |
| `AcmeDns`      | `acme_dns`      | `acme_dns`      |
| `AzureDns`     | `azure_dns`     | `azure_dns`     |
| `Beget`        | `beget`         | `beget`         |
| `CloudRu`      | `cloud_ru`      | `cloud_ru`      |
| `Cloudflare`   | `cloudflare`    | `cloudflare`    |
| `Desec`        | `desec`         | `desec`         |
| `DigitalOcean` | `digitalocean`  | `digitalocean`  |
| `Dnsimple`     | `dnsimple`      | `dnsimple`      |
| `EdgeCenter`   | `edgecenter`    | `edgecenter`    |
| `Gandi`        | `gandi`         | `gandi`         |
| `Gcore`        | `gcore`         | `gcore`         |
| `GoogleCloud`  | `google_cloud`  | `google_cloud`  |
| `Hetzner`      | `hetzner`       | `hetzner`       |
| `Nicru`        | `nicru`         | `nicru`         |
| `Ovh`          | `ovh`           | `ovh`           |
| `Porkbun`      | `porkbun`       | `porkbun`       |
| `Regru`        | `regru`         | `regru`         |
| `Rfc2136`      | `rfc2136`       | `rfc2136`       |
| `Route53`      | `route53`       | `route53`       |
| `SelectelV2`   | `selectel_v2`   | `selectel_v2`   |
| `TimewebCloud` | `timeweb_cloud` | `timeweb_cloud` |
| `VkCloud`      | `vk_cloud`      | `vk_cloud`      |
| `Yandex360`    | `yandex_360`    | `yandex_360`    |
| `YandexCloud`  | `yandex_cloud`  | `yandex_cloud`  |

A test parses `PROVIDERS.md` and asserts that its set of IDs equals `ProviderId::ALL` and that the
IDs under "Verified against the live API" are exactly those whose metadata has `verified == true`
(section 12.3).

### 2.5 Provider metadata and capabilities

Metadata is static data, present for every provider in every build. An application can show a
configuration form or decide what to offer for a provider whose client is not compiled in.

`ProviderMeta::recommended_readiness()` returns a crate-root `ReadinessPolicy`, available without
the inspector feature. Yandex 360 recommends `ReadinessPolicy::new(Duration::from_secs(60), 2)`; all
other providers recommend zero duration and zero resolvers. It is independent of
`default_propagation_timeout`, which remains 1680 seconds for Yandex 360 (section 8.16).

- `ProviderMeta`, `ConfigField`, `FieldKind`, `JsonShape`, `FieldConstraint`, `Capabilities`,
  `TypeSet`, `Preconditions`, `TtlSupport`, `ProviderDefaultTtl`, `ValueGuarantee`,
  `ProviderAddedRecord`, `AddedWhen`, `TxtBoundarySupport`, `SoaSerial`, `ApexNs` — `src/meta.rs`.
- `Operation` — `src/error.rs`.

What the metadata gives an application that generates its account form (section 13.3, decisions 115
to 118 and 120):

- `ConfigField::kind` says what value a key takes. `FieldKind::Json { shape }` is a JSON document,
  given as a string holding its text; `FieldKind::Multiline` is other multi-line text (a PEM block).
  The bounds of `FieldKind::Integer` lie within ±(2^53 − 1), `FieldKind::MAX_SAFE_INTEGER`, so a
  consumer that reads JSON numbers as doubles gets them exactly.
- `ProviderMeta::constraints` lists the rules over several keys as `FieldConstraint` values:
  `ExactlyOne`, `AtLeastOne`, `AllOrNone`. Every one is a rule the client enforces when it is built;
  `ProviderMeta::violated_constraints(given)` is the same check for a form. A key is given when it
  has a value other than `null`.
- `Capabilities::list_is_transfer` warns that `list_rrsets` is a zone transfer (RFC 2136), and
  `Capabilities::cancel_safe` is false where a call must not be dropped (nic.ru; section 3.2).
- `Capabilities::provider_added_records` lists the records a provider puts at a name of its own
  accord when the client creates a record there, as `ProviderAddedRecord { rtype, data, when }`: the
  type, the data in canonical text where it is fixed (`None`: any record of the type may be the
  provider's) and when it appears (`AddedWhen::NewSubdomain`). The client never removes them; an
  application reads the name after a create and removes what it does not want. Empty for every
  provider but Timeweb Cloud, whose new subdomains get the TXT record
  `v=spf1 include:_spf.timeweb.ru ~all` (section 13.3, decisions 129 and 131).
- The record-level extras of 0.5 (decisions 139 to 142): `txt_boundaries`
  (`TxtBoundarySupport::Kept` where the provider was seen to store, list and serve character-strings
  as written, else `NotKept`); `get_soa` and `update_soa`; `soa_fields`, the fields `update_soa`
  changes (empty exactly where `update_soa` is false), and `soa_fields_by_plan`, those of them the
  provider takes on some plans only; `soa_serial`, who moves the serial (`Provider`, `Application`,
  `Unknown`); and `apex_ns`, whether `set_rrset` writes the NS rrset at the zone apex
  (`NotWritable`, `Writable`, `WritableKeepingProviderServers`).
  `Capabilities::can_update_soa(field)` and `keeps_txt_boundaries()` answer for every variant of the
  version. A conformance test holds the values of every provider to a table with the reason.
- Every `#[non_exhaustive]` enum here documents, under "Unknown variants", how an application reads
  a variant added by a later version.

Not stated in the rustdoc:

- `Capabilities::can_read`: `TypeSet::AnyWithCode` excludes the pseudo-types, which have no code
  (section 2.2).
- `ProviderDefaultTtl::ForNewRecords` is the level of no provider at present: Timeweb Cloud had it
  until a live run showed that its default is a number a read reports, which is `Absent` (section
  13.3, decision 126).
- `ProviderDefaultTtl::Requestable` is the level of Cloudflare, Hetzner, nic.ru, and both providers
  whose `TtlSupport` is `NotSettable`, whose TTL is always the provider's.

Capabilities are per provider, not per client instance, and describe this version of the crate: a
provider without record-level operations in this crate (acme-dns, Beget) has `list_rrsets == false`
and so on. They are the same whether or not the provider's feature is enabled.

An unsupported operation is reported in exactly one way:
`Err(Error::Unsupported { provider, operation, part: None })`, or
`Err(Error::UnsupportedRecordType { provider, rtype })` for a type outside `record_types` or a write
to a read-only type. An unsupported part of an offered operation (the kept reading of TXT, a write
of the apex NS rrset, an SOA field) is `Error::Unsupported` with `part: Some(OperationPart::…)`.
Both are returned before any network request. A client never panics on an unsupported call and never
answers it with a success value. A conformance test calls every operation whose capability flag is
false and asserts the error and zero requests (section 12.3).

### 2.6 The provider trait

- `Provider` — `src/provider.rs`.

`id` and `check` are the only methods without a default body. Every other method has a default that
returns `Error::Unsupported` for its operation, so a client implements exactly what its capabilities
announce. The trait is declared with `-> impl Future<Output = …> + Send` so the futures are `Send`
by contract; implementations write `async fn`. There is no `async-trait` and no `dyn Provider`. The
checks every operation makes before any request, and their order, are in section 3.1.

The trait is not sealed: an application can implement it for a test double. Everything an
implementation has to return can be built outside the crate: the report types below have `new`
constructors, and `Error` has a constructor function for each kind (section 2.9). Adding a method
with a default body is not a breaking change; adding a required method is (section 13.2).

- `Expect`, `SetOutcome`, `DeleteOutcome`, `AddOutcome`, `RemoveOutcome`, `CheckReport`,
  `ZoneCheck`, `ZoneInfo`, `ZoneListing`, `SkippedRrset`, `SkipReason` — `src/provider.rs`.

The methods with a default body added in 0.5: `get_rrset_with(zone, name, rtype, txt)` and
`list_rrsets_with(zone, txt)`, the reads in a given reading of TXT, whose defaults call `get_rrset`
and `list_rrsets` for `TxtBoundaries::Joined` (and for a type other than TXT) and refuse `Kept` with
`Error::Unsupported` (part `TxtBoundariesKept`); `get_soa(zone) -> SoaFields` and
`update_soa(zone, &SoaFields) -> SetOutcome` (section 3.10), whose defaults are
`Error::Unsupported`. `set_rrset` and `delete_rrset` keep their signatures: the reading of a write
is that of its `RrSet` (for `delete_rrset`, of `Expect::Matches`). Every client of the crate
implements all four in its `impl Provider`, through the operation event (section 5.6): a client that
reads only the joined reading answers the two reads through `Call::…(..).joined`, which reports a
refused kept reading as the operation.

`time_bound(operation, grace) -> TimeBound`, also with a default body since 0.5, gives the
guaranteed upper bounds of a call before it is made (section 3.7, decision 145).

- `TimeBound`, `Bound`, `Unbounded` — `src/bounds.rs`. `TimeBound::NOT_STATED` is the trait's
  default; `TimeBound::new(after_stop, whole_call)` builds one for a test double;
  `TimeBound::under_deadline(budget)`, `Bound::duration`.

Staged changes, at a provider whose `Capabilities::staged_changes` is true (today nic.ru; section
11.3), are read and resolved by two methods with default bodies, added in 0.4.1:
`staged_state(zone) -> StagedState` reads whether the zone holds staged changes and the mark this
context holds for it; `settle_staged(zone, Resolution) -> Settled` declares them the application's
own and rolls them back, commits them, or commits them only if they are exactly the expected
changes. Their defaults are `Error::Unsupported`. A write or read refused because of staged changes
is `Error::Rejected` with a `Rejection` (`Error::rejection`).

- `StagedState` (`zone`, `staged`, `mark`; `new`), `StagedMark` (`pending`, `confirmed`, `unsure`;
  `new`), `PendingResolution` (`Commit`, `Rollback`), `Resolution<'a>` (`Rollback`, `Commit`,
  `CommitIf(&[StagedChange])`), `StagedChange` (`set`, `delete`, `add_txt_value`,
  `remove_txt_value`, `name`, `rtype`), `Settled` (`NothingStaged`, `Committed`, `RolledBack`),
  `Rejection` (`ForeignStagedChanges`, `OwnStagedChangesUnknown`, `StagedChangesNotAsExpected`;
  `as_str`) — `src/staged.rs`. The staged `Resolution` is exported at the crate root; the
  inspector's chain walk has a struct of the same name, `inspector::Resolution` (section 8.14). A
  test double builds a refusal with a reason by `Error::rejected(…).with_rejection(Rejection::…)`.

- `StopSignal`, `Stoppable` — `src/stop.rs` (section 3.9; decision 137). `StopSignal::new`,
  `StopSignal::after(Duration)`, `within(&self, Duration)`, `with_grace(&self, Duration)`,
  `stop(&self)`, `is_stopped`, `remaining`, `grace`; `Stoppable::new(&P, StopSignal)`, `client`,
  `stop_signal`, and `impl Provider for Stoppable<'_, P>`, which forwards all fourteen methods that
  take arguments, and `id` and `capabilities`, inside the stop's scope; a conformance test reads the
  trait and both wrappers (`AnyProvider`, `Stoppable`) and fails on a method one of them leaves to
  the default. A free constructor rather than a provided method of `Provider`, so that no name can
  collide with a method of another trait an application has in scope. Only `std::time::Duration`
  appears in the signatures; the deadline is kept on `tokio`'s clock.

### 2.7 Dispatch

- `AnyProvider`, with `AnyProvider::from_json`, `impl Provider for AnyProvider` and one `From<…>`
  impl per client — `src/providers/mod.rs`.

`from_json` returns `Error::NotCompiled { provider }` for an ID whose feature is off. With no
provider feature enabled the enum has no variants; it still compiles and `from_json` returns
`NotCompiled` for every ID. Forwarding is generated by one private macro that expands to a `match`
with a `#[cfg]` on each arm.

### 2.8 Configuration, credentials and the shared context

- `Context`, `ContextOptions`, `HttpProxy`, `TrustRoots` — `src/context.rs`.

Not stated in the rustdoc:

- The proxy rules, including what `proxy` and `exclusions` accept, are in section 5.1.
- `HttpProxy`'s `Debug` shows the URL, withheld if it contains `@`, and whether credentials are set
  (a code comment in the `Debug` impl in `src/context.rs`, not rustdoc).

`ContextOptions` selects the certificate authorities of HTTPS (section 5.1): `trust_roots`, a
`TrustRoots` (`Mozilla`, the default: Mozilla's roots compiled in; `Platform`: the operating
system's trust store, with the `platform-verifier` feature; `None`: only the roots the options add),
`russian_trusted_root` (default false: the compiled-in Russian Trusted Root CA in addition), and
`extra_root_certificates` (DER certificates in addition to both). `TrustRoots` has its three
variants in every build, like `ContextOptions` itself, and no type of `rustls`, `rustls-pki-types`
or `webpki-roots` appears in these signatures.

`Context::new` checks the options and fails with `Error::Config` for an empty or longer user agent
suffix or one outside printable ASCII, a zero timeout, and, when an HTTP provider is compiled in, an
extra root certificate that is not a usable DER trust anchor, `TrustRoots::Platform` without the
`platform-verifier` feature, `TrustRoots::None` with no root added by the options, or a proxy
setting that section 5.1 refuses (a SOCKS5 proxy without the `socks` feature included). It makes no
connection and needs no `tokio` runtime.

The proxy setting is a struct rather than a URL string so that the proxy password lives in a
`SecretString` like every other credential: a URL with embedded user info would carry it as plain
text, and is refused for that reason with a fixed text that does not repeat the URL.

The application creates one `Context` per process and builds every client from it. Per-name
serialization (hard rule 2) holds between clients that share a `Context` and not between clients
built from different ones (section 3.3).

Each provider module has the same three public types (Yandex Cloud adds `AuthorizedKey`, the typed
form of its key file). Examples in the source: one provider with a static token and one with
required settings.

- `CloudflareConfig`, `CloudflareCredentials`, `Cloudflare` — `src/providers/cloudflare/config.rs`
  and `src/providers/cloudflare/client.rs`.
- `SelectelV2Config::new` — `src/providers/selectel_v2/config.rs`.
- `AuthorizedKey` — `src/providers/yandex_cloud/config.rs`.

Rules that hold for every provider module:

- Type names are the provider ID in upper camel case: `AcmeDns`, `AzureDns`, `CloudRu`,
  `DigitalOcean`, `EdgeCenter`, `GoogleCloud`, `Rfc2136`, `SelectelV2`, `TimewebCloud`, `VkCloud`,
  `Yandex360`, `YandexCloud`, with `…Config` and `…Credentials`.
- Two ways to build a client, giving the same result. An application that stores
  `(provider ID, settings JSON, credentials JSON)` calls `AnyProvider::from_json`. An application
  with typed values builds `…Config` and `…Credentials` and calls `…::new`, then `AnyProvider::from`
  if it wants the enum. `from_json` is exactly: deserialize both objects, call `new`. The
  deserializing is one function for every client (`src/providers/stored.rs`): the settings first,
  then the credentials, with the errors of the next two rules.
- `…Config` rejects unknown keys. A key that belongs to the application (its own timeout, a label)
  must be removed before the JSON reaches the crate. Settings keys and the keys of the credentials
  object are a compatibility surface once released, because applications persist them: a key is
  never renamed or given a different meaning. The keys of the earlier TXT-only implementation are
  kept where a provider had one (section 11.3 lists the differences).
- `…Credentials` holds every field in a `secrecy` wrapper (optional secrets as
  `Option<SecretString>`, Yandex Cloud's key as `AuthorizedKey`, a struct of wrapped fields),
  including values that are identifiers rather than secrets but arrive in the secret object. A
  credentials type with optional secrets has a second constructor that takes them
  (`RegruCredentials::with_client_certificate`, `Route53Credentials::with_session_token`). It
  implements `Deserialize` and nothing that can print or serialize its contents; unknown keys are
  ignored. A credentials object that does not deserialize yields `Error::Config` with a fixed text
  naming the expected keys, never the deserializer's message, which can quote input.
- Settings and credentials are each a JSON object and nothing else. The deserializer derived for a
  struct also reads a JSON array, its elements taken for the fields in the order of their
  declaration, so `["token"]` would be credentials. The shared function therefore refuses a text
  whose first character other than JSON whitespace is not `{` before it deserializes: the settings
  with the position of that character, the credentials with their fixed text. It looks at the text
  in place and parses the credentials into no value on the way, so nothing of them is left behind
  unwiped. A credential value that is itself JSON text is held to the same rule: each registration
  of acme-dns (`registrations`, one object or a list of objects), and the key file of Yandex Cloud
  (`authorized_key`) and of Google Cloud DNS (`service_account_key`) given as a string. There the
  rule is made by the deserializer: the text is read through a wrapper whose visitor takes a JSON
  object only (`Object` in `providers/stored.rs`), which holds for each element of a list and parses
  the text once, into the client's own type. An array there is the client's fixed credentials error.
- No configuration error quotes a value. A settings object that does not deserialize yields
  `Error::Config` whose text is fixed apart from the line and column of the problem and, for a
  missing required key, that key's name (a constant of the crate): every client lists the required
  keys of its settings for this (`STORED_FORM` in its `config.rs`), and a conformance test holds the
  lists to the metadata. An unknown key is reported by position, not by name. A setting that fails
  validation is named by its key; its value is not repeated, so a `base_url` refused because it
  carries user info cannot leak the password in it. These texts are built from constants and numbers
  before any scrubber exists, which is safe for exactly that reason.
- Defaults are declared per field (`#[serde(default = "…")]`). A config in which every field has a
  default may use the container-level `#[serde(default)]` with a hand-written `Default`, as
  `CloudflareConfig` does. A config with required fields has no `Default` impl and no
  container-level default, so a missing required key is an error, not an empty string. Yandex
  Cloud's requirement is one of two keys (`folder_id` or `zone_ids`): its config has per-field
  defaults, a `Default` impl and a `new(folder_id)`, and the client's `new` checks that one of the
  two is set.
- `new` validates everything that can be validated without the network: URL policy (section 5.1),
  ranges, identifier formats, key material. It makes no request.
- A client type implements `Debug` by hand, printing non-secret settings only. It does not implement
  `Display`, `Serialize` or `Clone`. A compile-time test asserts the absence of `Display` and
  `Serialize` for every client and credentials type (section 12.2).
- Fields that hold a default TTL are named `ttl`; fields that override an endpoint end in `_url`;
  polling intervals end in `_poll_ms`; request spacing is `min_request_interval_ms`.
- Every `ttl` setting has the type `RrsetTtl` and the metadata kind `FieldKind::Ttl`. It is a number
  of seconds within the provider's bounds, or the string `"provider_default"`, which is accepted
  exactly where `Capabilities::provider_default_ttl.can_request()` holds and is `Error::Config`
  naming the key elsewhere. Earlier values keep their meaning: every number means what it meant
  (Cloudflare's `1`, the API's "automatic", is the provider's default); a missing key is the
  provider's documented default (Timeweb Cloud: 600, the TTL the provider gives a record written
  without one); `null` keeps its per-provider meaning where one was accepted (RFC 2136: the default
  60; Timeweb Cloud: the same 600, which is what "the provider's default" was) and is refused
  elsewhere. `null` is not the spelling of the provider's default because RFC 2136 already reads it
  as "the default number", and in `RrSet` it means "not stated". All providers share the type, so a
  provider that later gains a write form for its default changes what validation accepts, not a
  public field's type.

### 2.9 Errors

- `Error`, `ErrorKind`, `Operation`, `ProviderCode`, `StopCause`, `OperationPart` — `src/error.rs`.
  `Error::Unsupported` has a field `part: Option<OperationPart>` (`TxtBoundariesKept`, `ApexNs`,
  `SoaField(field)`) for a part of an offered operation, read with `Error::unsupported_part()` and
  built with `Error::unsupported_for(provider, operation, part)`; `OperationPart::as_str` is its
  stable identifier (`txt_boundaries_kept`, `apex_ns`, `soa_field:<field>`) and its `Display` names
  it in prose (decision 143). `TxtBoundaries::as_str` is `joined` or `kept`. `Operation` has
  `GetSoa` and `UpdateSoa` (`get_soa`, `update_soa`). A call ended by its `StopSignal` is
  `Error::Stopped { cause, unsettled, detail, maybe_applied }`, kind `stopped`, retryable;
  `Error::stop_cause()` and the constructor `Error::stopped(cause, unsettled, detail)` (section
  3.9).
- `Detail` — `src/redact.rs`.

Properties:

- `Error` is `Clone + Send + Sync + 'static`. It has no `source()`: the errors of the HTTP stack are
  not exposed, and their text can contain a URL with a query string.
- `Detail` is at most 512 bytes and contains no control characters, whoever built it.
- Inside the crate a `Detail` comes from three places: a constant text; text composed only of
  constants, static key names and numbers (`Error::settings_syntax`, `Error::settings_missing_key`,
  the transport's configuration errors); or `Scrubber::detail(&str)`, which applies the redaction of
  section 5.5 before the bounding. Provider clients do not call `Detail::new` or the public `Error`
  constructors that take text; a source scan in the conformance tests fails if a file under
  `src/providers/` does. This is the mechanism behind hard rule 1 for errors; the tests of section
  12.2 check its result.
- `Detail::new` and the `Error` constructors are public so that the trait can be implemented outside
  the crate (a test double has to return errors). They bound and clean the text and nothing more.
  There is no scrubber behind them, so keeping secrets out of that text is the caller's duty.
- Request bodies and request headers never contribute to a `Detail`.
- `ErrorKind::as_str` is what an application maps to its own error codes. The identifiers are part
  of the public API.
- `Error::Rejected`, `Error::InvalidInput` and `Error::RateLimited` carry
  `code: Option<ProviderCode>`, the provider's own code for the refusal; `Error::provider_code()`
  returns it, and `None` for every other kind. A `ProviderCode` is 1 to 64 bytes of ASCII letters,
  digits and `_ - . :`; a numeric code is written in decimal. It has no public constructor, so an
  error built outside the crate has none. Inside the crate it is taken only from the field the
  provider's documentation (or lego, or its client code) names as the error code. For the HTTP
  clients it is built only by `Scrubber::code`, which drops the code when scrubbing would change it
  in any way, or when it contains a registered secret (fixed, or the current or previous one of a
  run-time slot), compared in any ASCII case, as the secret itself, as the hex spelling of its UTF-8
  bytes, or as standard or URL-safe base64 with or without padding, and then applies the alphabet
  and length check. Part of a secret, or any other spelling, is not detected. The RFC 2136 client
  builds its code from a crate constant chosen by the answer's RCODE (the mnemonic of RFC 2136
  section 2.2, or the number); nothing the server sent enters it. A code is never cut or altered,
  only kept or dropped. The value belongs to the provider and is only as stable as the provider
  keeps it, so an application matches on `(ProviderId, code)` and treats `ErrorKind` as the primary
  classification. `None` means the provider gave no code, the crate does not read one for that
  provider, or the client refused the request itself.
- `Error::detail()` returns the `Detail` of the nine kinds that carry one and `None` for the rest
  (section 13.3, decision 119). It is the text `Display` prints after the kind's prefix. A unit test
  names every field of every variant, so a variant or a field added later is not left out by
  accident.
- Retryability is a property of the kind. Every operation is safe to repeat (section 3.2).
  `PreconditionFailed` is not retryable and `Conflict` is: the first is the caller's expectation
  being wrong, the second a race the next attempt resolves by reading again.
- Every variant of `Error` that a call can return carries `maybe_applied: bool`, and
  `Error::maybe_applied()` returns it: whether the call may have changed the provider's state.
  `false` is a statement of certainty (nothing that changes state was carried out), `true` means
  unknown. The one variant without the field is `NotCompiled`, which is returned when a client is
  built and never by a call; it answers `false`. `Error::with_maybe_applied` sets the field for an
  implementation outside the crate. The constructors `Error::transient` and `Error::protocol` set
  it, since they know nothing about the call and those two kinds leave an outcome open; the other
  constructors leave it unset, as an error that was decided before a request or is the refusal of
  one. How the clients of the crate decide it is in section 5.3.

The inspector has its own error type (section 8.2); names and records have `NameError` and
`RecordError`. None of them wraps a third-party type.
