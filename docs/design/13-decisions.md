# zonewright design: Versioning and design choices

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 13. Versioning, choices, open points

### 13.1 MSRV

`rust-version = "1.99"`, one value for the whole crate. Decided by the maintainer on 2026-11-14.

The dependency tree would allow less: the highest `rust-version` any dependency declares, in every
feature combination, is 1.88 (the Unicode data crates under `idna`, and `hickory-proto` for the
inspector; section 9.4). The crate declares 1.99 because that is the toolchain its known consumers
build on and the oldest one the gates are run with; a lower value would be a promise nobody checks.
Raising it later is a one-line change and, before 1.0, a minor-version event.

### 13.2 SemVer notes

Before 1.0 a breaking change raises the second number. To keep that rare:

- `#[non_exhaustive]` enums: `ProviderId`, `Error` and each of its variants, `ErrorKind`,
  `Operation`, `OperationPart`, `NameError`, `RecordError`, `RrsetTtl`, `TxtBoundaries`,
  `FieldKind`, `JsonShape`, `FieldConstraint`, `TypeSet`, `Preconditions`, `TtlSupport`,
  `ProviderDefaultTtl`, `ValueGuarantee`, `TxtBoundarySupport`, `SoaSerial`, `ApexNs`, `SkipReason`,
  `Expect`, `SetOutcome`, `DeleteOutcome`, `AddOutcome`, `RemoveOutcome`, `SvcParam`, `AnyProvider`,
  `CnameError`, `StopCause`, `TrustRoots`, `AddedWhen`, `Bound`, `Unbounded`, the staged-change
  enums `PendingResolution`, `Resolution`, `Settled` and `Rejection`, and in the inspector `Answer`
  and its variant `Records`, `ChainEnd` and its variants, `Condition`, `NsDiscovery`, `NsSource`,
  `IpFamilies`, `NotAsked`, `AddressRefusal`, `DiscoveryFailure`, `InspectorError` and each of its
  variants.
- `#[non_exhaustive]` structs: `ProviderMeta`, `ConfigField`, `Capabilities`, `CheckReport`,
  `ZoneCheck`, `ZoneInfo`, `ZoneListing`, `SkippedRrset`, `ContextOptions`, `HttpProxy`, every
  `…Config` and `…Credentials`, `yandex_cloud::AuthorizedKey`, `google_cloud::ServiceAccountKey`,
  `ProviderAddedRecord`, `TimeBound`, `StagedMark`, `StagedState`, `CnameChain`, and in the
  inspector `InspectorConfig`, `NameServer`, `WaitOptions`, `ServerReport`, `Report`, `Question`,
  `Expectation`, `TxtStrings`, `Resolution` and `ChainLink`.
- Exhaustive on purpose: `Mx`, `Srv`, `Caa`, `Tlsa`, `Svcb`, `Soa`, `Sshfp`, `Ds`, `SoaFields`,
  `SoaField` (RFC 1035, RFC 4255 and RFC 4034 fix their fields), and `CharacterStrings`, whose
  inside is private. So are the struct variants of the metadata enums `FieldKind` (`Integer`,
  `Json`, `Ttl`) and `TtlSupport` (`PerRrset`, `PerRecord`): a consumer has to honor every
  constraint they carry, and a field added later would be ignored by an older consumer, which would
  then offer values the client refuses; a new constraint is a new variant instead, which an older
  consumer reads with the documented safe reading of an unknown variant. And `SvcParam::Other`
  (`key`, `value`): RFC 9460 fixes an unknown parameter as its key number and wire value.
- `zonewright-mock`: `Seed`, `Record` and similar data structs are exhaustive on purpose, so tests
  can write them as literals; a new field is a breaking change of the mock and, with the shared
  version, a minor release of both crates. `#[non_exhaustive]` in the mock: every public enum except
  `dns::Role`, `dns::Proto`, `rfc2136::Op` and `socks::Destination` (RFC 1928 fixes its address
  types), the values of `changes` (`Change`, `ChangedRrset`, `Origin`, `Published`), `echo::Echoed`,
  `echo::Spelling`, `link::LinkOptions` (with `new`) and `soa::ZoneSoa` (with `new`).
- The `#[non_exhaustive]` structs that an implementation of `Provider` has to return (`CheckReport`,
  `ZoneCheck`, `ZoneInfo`, `ZoneListing`, `SkippedRrset`, `StagedState`, `StagedMark`, `TimeBound`)
  have `new` constructors taking today's fields. A field added later gets a default in `new` and a
  setter, so existing callers keep compiling. The errors such an implementation returns have
  constructors too, so a test double can return what a client of the crate returns: `Error::stopped`
  for a stop, `Error::rejected` with `Error::with_rejection` for a refusal with a `Rejection`, and
  `Error::with_maybe_applied`.
- Not breaking: adding a provider (ID, feature, variant), an error kind with its constructor, a
  capability field, a setting with a default, a refreshed type-mnemonic table, a trait method with a
  default body, raising a listing or size limit.
- Breaking: renaming or removing a setting or credentials key, changing a persisted ID (never done),
  changing the canonical text of a type that already has one, adding a required trait method, and
  moving to an incompatible version of `secrecy`, because `SecretString` is in public signatures.
  Moving to a new version of a private dependency (`reqwest`, `rustls`, `hickory-proto`, `jiff`) is
  not breaking.
- Changing a type from "generic form" to its own canonical form (section 4.7) changes how existing
  values of that type are written. It is listed in the changelog and treated as breaking.
- 0.5.0: breaking, a `set_rrset` of the NS rrset at the zone apex is `Error::Unsupported` (part
  `ApexNs`) instead of `Error::InvalidInput` where the provider cannot write it, and stays
  `InvalidInput` with `Expect::Any` or `Expect::Absent` where it can (decision 142);
  `zonewright-mock` gains SOA conversion in its link and the zone-settings helper `soa::ZoneSoa`.
  Not breaking: the trait methods with default bodies (`get_rrset_with`, `list_rrsets_with`,
  `get_soa`, `update_soa`; an application's forwarding wrapper does not forward them until it adds
  them), the capability fields, `Operation::GetSoa` and `UpdateSoa`, the field
  `Error::Unsupported::part` and its type `OperationPart`, `RecordError::KeptStringsInJoinedSet`,
  `Expectation::txt_boundaries`, the new public types, the constructors for test doubles
  (`StagedMark::new`, `Error::with_rejection`, `TimeBound::new`), the re-export of `serde_json` in
  the mock, and canonical TXT text that spells other cuts (values of the kept reading only).
- Third-party types in the public signatures of `zonewright`: `secrecy::SecretString` (credentials),
  and the `serde` traits as implemented for public types. Nothing from `reqwest`, `rustls`,
  `hickory`, `jiff`, `serde_json`, `tokio` or `bytes`.
- Third-party types in the public signatures of `zonewright-mock` (decision 148): `axum` types
  (`Router`, `Response`) and, through `axum`'s re-exports, `http` types (`Method`, `StatusCode`,
  `HeaderMap`) and `bytes::Bytes`; `serde_json::Value` and `serde_json::Map`. The mock re-exports
  `axum` and `serde_json`. Moving to an incompatible version of `axum` or `serde_json` is a breaking
  change of the mock and, with the shared version, a minor release of both crates. Nothing from
  `hickory`, `tokio` or `aws-lc-rs` is public.
- The `tokio` runtime is required at run time by every provider client and by the inspector. This is
  part of the contract although no `tokio` type is public.

### 13.3 Design choices

Choices not fixed by `AGENTS.md`, each with its reason and, where there was one, the alternative
that was rejected. The maintainer can overrule any of them.

Foundations:

1. **Async runtime: tokio.** The HTTP client requires it and both known consumers run on it. A
   runtime-agnostic design would need its own timers, locks and sockets for no present user.
2. **MSRV 1.99.** Section 13.1.
3. **TLS: the crate builds its own `rustls::ClientConfig` with an explicit `aws-lc-rs` provider and
   hands it to the HTTP client.** With the `rustls-no-provider` feature the ordinary path panics if
   the application installed no process-wide provider, and library code must not panic; installing
   one from a library is ruled out by decision 3. Rejected: requiring the application to install a
   provider (a panic at a distance); `reqwest`'s `rustls` feature (not what `AGENTS.md` prescribes).
   Cost: `rustls` must match `reqwest`'s line (section 9.3).
4. **No system CA certificates is not a construction error.** A reject-all verifier is installed
   instead (section 5.1), so loopback tests and builds without HTTPS providers in use do not depend
   on the host's certificate store. Rejected: probing the store separately, as an earlier
   implementation did, which needed another dependency and a re-executed test binary.
5. **HTTP/1.1 only; `reqwest` without `json` and `http2`.** Section 5.1 and 9.3.
6. **`Cargo.lock` is committed.** The gates, in particular the ban on `ring`, are reproducible only
   with pinned versions; a library's lock file does not affect its users.
7. **Workspace layout `dev/zonewright` and `dev/mock`.** The mocks are several thousand lines used
   by integration tests of every provider; as a separate crate they compile once and cannot leak
   into `zonewright`. The mock crate is published too, as `zonewright-mock` with the same version,
   so that the tests build from the package and applications can test against the mocks.
8. **Stateful mock servers on `axum`, not a request-matching mock library.** Section 12.1. Rejected:
   rewriting the suites for a mock library, which would lose the state-based assertions.
9. **RFC 2136: hand-written wire format and TSIG, not a DNS client library.** It is existing,
   tested, self-contained code; its feature then needs no dependency beyond the HMAC, and
   `hickory-proto` offers TSIG signing only together with its DNSSEC machinery.
10. **Third-party public types: `secrecy` and `serde` trait impls only.** Section 13.2. In
    particular stored configuration enters as JSON text (`&str`, `&SecretString`), not as
    `serde_json::Value`.
11. **User agent `zonewright/<version>` with an optional application suffix.** Providers can
    identify the library; the application can identify itself without replacing that.

Names and records:

12. **Owner and zone names are one strict type, always absolute, shown with a trailing dot; names
    inside RDATA are a second, permissive type (`TargetName`).** A relative name is ambiguous
    without its zone, and the two earlier implementations each needed helper functions to convert at
    every provider boundary. The split exists because the crate chooses which names it will write
    records at, but not which names an existing zone points to. Rejected: separate zone, owner and
    relative types (more conversions, no extra safety, since "is this inside that zone" is checked
    at run time either way).
13. **Wildcard and underscore labels are valid; other non-LDH octets are not.** Covers every record
    the consumers produce; keeps path and query encoding of names trivial.
14. **`RecordType` is a code plus named pseudo-types, not a string.** Open as decision 4 requires,
    cheap to copy and compare, and a misspelled type is an error rather than a new type. ALIAS and
    ANAME are needed because two providers list them.
15. **TTL is `Ttl`, an integer newtype; an rrset states `Option<RrsetTtl>`, a number or the
    provider's default.** Sections 2.2 and 3.6. `None` is "not stated" in reads and writes alike, so
    a set read and written back keeps its TTL. Rejected: one four-state enum (keep / number /
    default / unknown), whose "keep" and "unknown" are one meaning; a magic number for the default.
16. **`RecordData` is canonical text without an embedded type.** The rrset carries the type. The
    text is what an application stores and compares; a tagged union of typed records would close the
    set that decision 4 opens.
17. **A TXT value is the joined byte string; character-string boundaries are not preserved.**
    Section 4.4. Rejected: keeping boundaries, which no two providers preserve alike. Amended by
    decision 138 (2026-12-08): the joined value is the default reading, and the kept reading exists
    on request where a provider was seen to keep the strings.
18. **Unquoted TXT text containing whitespace is rejected by the parser.** Section 4.4.
19. **Provider text that does not parse is kept as non-canonical data instead of failing the
    listing.** Section 4.9.
20. **Unknown types use the RFC 3597 generic form.** It is the standard's own answer and needs no
    per-type code.

Operations:

21. **Writes take a precondition (`Expect`) instead of separate create and replace methods.** One
    parameter expresses create-only, replace and compare-and-swap, and it maps onto the conditional
    writes two providers have. It is how an application that edits rrsets of any type avoids
    overwriting a concurrent change, which the TXT value operations give only for TXT.
22. **Operations read before they write and report "no change".** Makes repeats cheap and outcomes
    truthful.
23. **Outcomes do not claim knowledge the client lacks**: `Accepted` for blind writes,
    `credentials_verified`, `Unsupported` for acme-dns removal. Rejected: the earlier behavior of
    answering a removal that cannot be done with "not present".
24. **An existing rrset keeps its TTL; the provider's default is requested, never implied.** Section
    3.6. Rejected: a fixed TTL on every write; reading "no TTL" in a write as "the provider's
    default", which would let a value added without a TTL reset an rrset's TTL.
25. **The lock key is the owner name; the locks live in `Context`.** Section 3.3.
26. **Every part of a call is bounded, and the call itself can be bounded from inside by an optional
    cooperative deadline and stop.** Rewritten by the maintainer's decision of 2026-12-08 (decision
    137), which replaces the decision of 2026-11-14 that a call has no overall deadline and is
    bounded from outside by dropping its future. Sections 3.7 and 3.9. Every network call has a
    timeout, repeats are bounded, polling and paging are bounded; a call in isolation is therefore
    bounded by a sum of terms, but a call in a process with other calls is not, since lock, pacing
    and token queues order it behind any number of others. The model of calls has two ways to bound
    a call: dropping its future at any await point (safe where `cancel_safe` is true), and a
    `StopSignal` with an optional deadline, given to a `Stoppable` view, which ends the call at a
    safe point, never abandons a write in flight, finishes the settling the call is in and returns
    `Error::Stopped`. The deadline is opt-in: a call made without the view has none, and nothing in
    the crate imposes one.
27. **A stale zone identifier is re-resolved once before "not found" is believed.** Section 3.8.
28. **Unsupported operations are default trait methods returning a typed error; the trait is not
    sealed.** Section 2.6.
29. **Capabilities and metadata are static per provider and present in every build.** An application
    can describe a provider it did not compile in.
30. **SOA and the apex NS set are not writable in this version.** A guard rail, lifted when a
    consumer needs it. Replaced by decisions 140 to 142 (2026-12-08): `get_soa` and `update_soa`
    with a read after the write; the apex NS through `set_rrset` under `Expect::Matches` where
    `Capabilities::apex_ns` allows it.
31. **Settings are strict (`deny_unknown_fields`).** A typo in a key is an error at construction,
    not a silently ignored setting.
32. **Automatic retries follow the letter of the engineering rule: idempotent requests only, also
    for rate-limit answers and rejected tokens.** Section 5.3 and open point 2.

Errors and secrets:

33. **`Error` is an enum with a separate `ErrorKind` and stable kind identifiers.** Variants carry
    typed context (zone, name, status, wait); the kind is what an application switches on and maps.
34. **Inside the crate, error text is built only through the scrubber; public constructors exist for
    implementations outside it.** Section 2.9. A source scan keeps provider clients off the public
    constructors. Rejected: private constructors only, which would make the unsealed trait
    impossible to implement.
35. **Errors carry no `source`.** Section 2.9.
36. **The crypto module is private and keeps a parsed key, not key bytes.** Section 6.

DNS-01 and the inspector:

37. **`challenge_name` drops a wildcard label.** That is what RFC 8555 prescribes; refusing
    wildcards, as one earlier implementation did, pushed the same step into every caller.
38. **CAA policy lookups and CNAME-target policy are out.** Section 7.4.
39. **Inspector: own transport over `hickory-proto`, discovery through recursive resolvers or a
    static list.** Section 8.1. Descent from the root was left out at first and added on 2026-12-06
    as a third way (decision 111).
40. **Every round asks every server; success is one round in which all agree.** Section 8.6.
41. **Default resolvers are three public ones; the application can replace them.** It works out of
    the box; see open point 4. **Discovered private addresses are refused by default** (section 8.3,
    open point 16).
42. **A static server list is ordinary configuration, not a test-only switch.** In a library the
    application writes the configuration in code; hiding the option would only force tests through a
    back door.
43. **Too many name servers is an error, not a truncated list.** Section 8.3.

Build:

44. **Provider feature names equal provider IDs, underscores included.** Section 9.1.
45. **Private `__` features for dependency groups.** Section 9.1.
46. **One directory per provider with metadata always compiled and the client behind the feature.**
    Section 10.
47. **A scan enforces the per-provider tests.** Section 12.3.

Added later:

48. **`PreconditionFailed` and `Conflict` are different errors.** One is the caller's expectation
    not holding and never succeeds on repetition; the other is a race the provider caught and the
    next attempt resolves.
49. **A listing returns `ZoneListing` with a `skipped` list instead of a bare vector.** What the
    model cannot hold is reported rather than dropped, without widening `RecordType` to arbitrary
    strings. Rejected: omitting such sets with only a log line, which an application that reconciles
    a zone cannot act on.
50. **The full IANA mnemonic table is built in.** A provider's type name then maps to a code in
    every realistic case.
51. **`Capabilities::txt_values` states what the TXT value operations guarantee against outside
    writers.** The guarantee differs by provider and an application must be able to read it.
52. **No proxy from the environment; an explicit proxy setting only.** Section 5.1 and item 15 of
    section 13.4. Proxy environment variables are ignored with and without the setting.
53. **A rejected token or a failed unconditional whole-set write is not repeated by the transport.**
    Section 5.3.
54. **acme-dns adds always report `Accepted`, and its memory is bounded and expires.** Section 11.3.
55. **Response cap 4 MiB, page limit 1000.** Section 5.4.
56. **The provider's default TTL has three capability levels.** Section 2.5, `ProviderDefaultTtl`.
    Timeweb Cloud could request it only for new records; a bool would either overstate it or hide
    it. Timeweb Cloud is `Absent` since decision 126. The `ttl` setting's spelling is
    `"provider_default"`, not `null` (section 2.8).
57. **An accepted write whose answer cannot be read is `Transient`, also outside a poll.** Section
    3.7. Hetzner's 2xx write answer without a readable action and an action or change with a status
    the client does not know leave the outcome unknown; `Protocol` would tell the caller not to
    repeat an operation that is safe to repeat.
58. **A raw member of a deserialized set is never parsed.** Sections 2.2 and 4.9. A client keeps
    some text non-canonical although the strict parser accepts it; parsing it on the way back from
    storage changed the set and could change what a record means.
59. **SVCB and HTTPS data in service mode must be self-consistent.** Section 4.6. RFC 9460 section
    2.4.3 asks it of both roles the crate plays; the rule is checked in one place, so the text,
    typed and wire paths cannot differ.
60. **The Route 53 TXT read uses the record-level rule for shared names.** Section 11.3. Asking for
    one rrset would rest on a property of the API that no source states.
61. **reg.ru compares owner names after trimming at both levels, and refuses a plan that would
    remove a record without a content before any write.** Section 11.3. Two levels that disagree
    about which records a name holds are worse than either reading; and the refusal that protects
    the other records of the type must come before the plan's creates, not after them.
62. **A whole-set client does not repair surplus singleton records.** Section 3.4. It answers
    `Error::Protocol` and writes nothing; no whole-set API is known to return such a set (decided by
    the maintainer on 2026-11-16).
63. **The default trust set is Mozilla's roots, compiled in.** Decided by the maintainer on
    2026-11-16. Section 5.1. `TrustRoots::Mozilla`, from `webpki-roots`, verified by `rustls`'s
    WebPKI verifier with the crate's provider; what a context trusts does not depend on the machine.
    `TrustRoots::None` leaves only the roots the options add.
64. **The operating system's trust store is an optional feature.** Decided by the maintainer on
    2026-11-16. Section 5.1. `TrustRoots::Platform` needs the cargo feature `platform-verifier`,
    which no other feature enables; without it the variant is `Error::Config` from `Context::new`.
65. **The Russian Trusted Root CA is compiled in and opt-in.** Decided by the maintainer on
    2026-11-16. Section 5.1. `ContextOptions::russian_trusted_root`, default false: an additional
    authority can issue a certificate for any provider's host, so it is trusted only when the
    application asks, per context.
66. **A caller-supplied `rustls::ClientConfig` is not accepted.** Decided by the maintainer on
    2026-11-16. It would put a `rustls` type into the public API and tie the crate's version to
    `rustls`'s; and it would bypass what the crate guarantees itself: the explicit crypto provider
    (decision 3), ALPN `http/1.1`, the client identity of a provider that needs one, and the
    verification of an `https://` proxy with the context's anchors. Trust is chosen with
    `TrustRoots`, `russian_trusted_root` and `extra_root_certificates` instead.
67. **SOCKS5 support is the cargo feature `socks`.** Decided by the maintainer on 2026-11-16.
    Section 5.1. Cargo unifies features, so `reqwest`'s `socks` enabled unconditionally would reach
    every `reqwest` client of the application. Without the feature a `socks5://` or `socks5h://`
    proxy is `Error::Config`; `HttpProxy` is the same in every build.
68. **The compiled-in Russian root is not gated by its expiry date.** Section 5.1. `rustls` keeps no
    dates for a trust anchor, so the root stays trusted after 2032-02-27 in a build that carries it,
    as a root Mozilla removed stays trusted until `webpki-roots` is updated. Enforcing the date
    needs a certificate verifier of the crate's own in front of two `rustls` verifiers, judged at
    each handshake; that is more verification code than a date which a release has to act on anyway
    justifies. The documentation states the fact, and `roots/README.md` requires the replacement
    release.
69. **The documentation build uses no unstable rustdoc feature.** Decided by the maintainer on
    2026-11-24. Section 9.3. Labeling every feature-gated item on docs.rs with the feature it needs
    takes rustdoc's `doc_cfg`, which exists only on a nightly toolchain; a change of it would break
    the documentation build of a version that is already published, until the next release. The
    module documentation and the README say which feature an item needs instead.
70. **Shared provider code is gated on private layer features, not on lists of provider features.**
    Decided by the maintainer on 2026-11-24. Section 9.1. `__provider`, `__rrsets`, `__txt_dialect`
    and `__record_text` are enabled by the provider features whose clients use the layer, so a new
    provider is one line of the manifest instead of an entry in every `cfg` condition of the shared
    files, where a missed one showed only in the build with that feature alone. The public features
    and what each enables are unchanged. Rejected: one private feature per shared helper, which
    would give every re-export of `http/mod.rs` a feature of its own; a condition that names the few
    users of one helper stays a list. Lint allowances use `not(feature = "all-providers")` (section
    9.2).
71. **Stored configuration is parsed by one function, and the zone-ID cache forgets an entry
    itself.** Decided by the maintainer on 2026-11-24. Sections 2.8 and 10. Every client had its own
    copy of the two parsers and, where it caches zone identifiers, of the function that drops one;
    the copies were the same code with different texts. `providers/stored.rs` and
    `ZoneCache::forget` replace them; a client keeps its texts as data (`STORED_FORM`) and its
    `from_json`, which names its type. The error texts did not change. Code that a provider's API
    decides (the error-message extractor, zone lookup and `check`) is not merged, also where the
    versions of two clients look alike.
72. **Polling goes on through a look that is throttled or lost.** Decided by the maintainer on
    2026-11-24. Section 3.7. A look that fails with `RateLimited` or `Transient` says nothing about
    the write the provider accepted; ending the operation there made the application repeat a write
    that had succeeded, and under throttling of the status request that was the common outcome. The
    failed look counts toward the maximum number of looks, so the duration stays bounded; a stated
    wait over 30 s ends the polling, as it ends the transport's own waiting. Any other failure of a
    look still ends it at once.
73. **The error says whether the call may have changed the provider's state.** Decided by the
    maintainer on 2026-11-24. Sections 2.9 and 5.3. `Error::maybe_applied()`, backed by a field of
    `Transient` and `Protocol`, the two kinds that leave an outcome open; it reverses the earlier
    choice that the public error carries no such flag, under which an application could not tell a
    request that was never sent from a write that may have happened and had to clean up after both.
    The fact is collected per call (the transports report to the call, the call decides when it
    returns), because a per-request answer is wrong for a write of several requests. An answer of
    the 4xx class counts as a refusal. Rejected at first, and adopted on the same day by decision
    98: a flag on every kind, which only the part-way refusal of a write of several requests seemed
    to need. Rejected: turning such a refusal, or a `Protocol` error after a write, into
    `Transient`, which would hide the provider's status, code and stated wait, and would undo the
    clients' deliberate choice of `Protocol` for an answer that contradicts the write.
74. **A 503 states its wait, and an oversized 5xx or 429 answer keeps the meaning of its status.**
    Decided by the maintainer on 2026-11-24. Sections 5.3 and 5.4. `Retry-After` on a 503 is waited
    out up to the inline limit of 30 s, and a longer one ends the attempts instead of being
    undercut. A body over the 4 MiB limit no longer turns a 5xx answer or a 429 into the
    non-retryable `Protocol`.
75. **A listing is bounded in bytes as well as in pages: 64 MiB.** Decided by the maintainer on
    2026-11-24. Section 5.4. A thousand pages of 4 MiB are 4 GiB; the bound is on the response
    bodies read, measured where they are read, because the page loop sees only items and a bound on
    items would mean something else for every provider.
76. **A token is kept for at least 30 seconds, whatever lifetime is stated for it.** Decided by the
    maintainer on 2026-11-24. Section 5.7. A stated lifetime of zero or a few seconds is almost
    always a host clock that runs ahead, not a token about to expire; fetching a token for every
    call serialized all callers on the exchange. The floor relies on the invalidation of a refused
    token, which was already there. Rejected: treating zero as "no lifetime stated", which would
    keep a token that may really be expired for the default of an hour.
77. **A dropped call is reported as `canceled`.** Decided by the maintainer on 2026-11-24. Section
    5.6. The operation event is the one record of a call at the level of operations; a call the
    application gave up on may have sent its write, and it left no such record. `canceled` is a
    value of `outcome` outside the error kinds, which a subscriber that maps outcomes has to know.
78. **An encoded secret that outruns the decoded part of an error text is found by its head.**
    Decided by the maintainer on 2026-11-24. Section 5.5. The decoded check reads at most 64 KiB,
    which for any secret longer than about 37 bytes is less than its widest encoding; an encoding
    that began in the part a `Detail` shows and ended behind those 64 KiB was a stated limit, and
    its beginning stood in the `Detail`. Where the limit cuts the look-ahead, the end of every
    decoded layer is now searched for the first bytes of a secret, and the message is withheld on a
    find; section 5.5 has the argument that no such encoding escapes, and the bound on the work is
    unchanged. Rejected: a check of whether the cut falls inside an escape, which is not complete,
    and decoding the whole look-ahead, which is megabytes in each of 84 layers.
79. **The scrubber reads only the beginning of a text that can reach the `Detail`.** Decided by the
    maintainer on 2026-11-24. Section 5.5. An error body of up to 4 MiB was copied and searched
    whole for 512 bytes of text. The replacement of the encoded needles now produces a beginning of
    the redacted text, as long as the later steps read, from a part of the text; the `Detail` is the
    same as before for every text. Rejected: cutting the text at a fixed length before scrubbing,
    which changes the result where replacements shorten the text (a body that repeats a token) and
    would need an argument of its own for every rule of the scrubber; a beginning of the redacted
    text needs one argument and leaves the rules as they are.
80. **A scrub holds no lock; the list of run-time secrets is replaced, never changed.** Decided by
    the maintainer on 2026-11-24. Section 5.5. The scrubber's lock was held for the whole of a
    scrub, which made the error paths of one client and its token registration wait for each other.
    The list of secrets is now an immutable shared value that a registration replaces, and its
    secrets are shared by counted pointers, so there is still one copy of each secret and it is
    wiped when the last list that holds it is dropped. Rejected: a per-scrub copy of the needles,
    for the copies of secret material it makes.
81. **A wire-format name that cannot be read says why.** Decided by the maintainer on 2026-11-24.
    Section 2.1. `TargetName::from_wire` reported a name cut short, a compression pointer or
    reserved label type, and octets after the root label as `BadLabelLength`, the error of a label
    that is empty or longer than 63 octets, which a wire-format name cannot have. `NameError` has
    the variants `Truncated`, `BadLabelType` and `TrailingData` for them. Rejected: rewording
    `BadLabelLength` to cover all four, which leaves a caller unable to tell them apart.
82. **A closing quote ends its field.** Decided by the maintainer on 2026-11-24. Sections 4.1 and
    4.4. The strict parser read `"a""b"` as two strings and `alpn="h2"port=443` as two parameters,
    where zone-file text ends a field at whitespace; the crate's own canonical text never has such a
    field, and two clients (Yandex Cloud, and Route 53 at record level) already took strings with
    nothing between them for text whose meaning is not established. Such text is now a syntax error
    for every type in text an application passes in: `RecordData::parse`,
    `RecordData::parse_relative` and a stored `RrSet`. The rule is not applied to a provider's
    answer (decision 99).
83. **Wire SVCB data with `mandatory` keys out of order is malformed.** Decided by the maintainer on
    2026-11-24. Sections 4.6 and 4.8. RFC 9460 section 8 fixes the order of the keys on the wire
    (strictly increasing) and section 2.2 calls a value that is not in the expected format
    malformed; the crate accepted such a list and sorted it, so the inspector reported a record no
    conforming client would use as if it were sound. The check is on the wire path only: text and
    typed input may list the keys in any order (section 8) and keep being sorted, by the one
    function that also normalizes them. Rejected: refusing an unsorted list everywhere, which would
    refuse valid zone-file text.
84. **The typed CAA API lower-cases the tag.** Decided by the maintainer on 2026-11-24. Section 4.5.
    `Caa::to_data` refused a tag with an uppercase letter that the text parser and the wire decoder
    accept and lower-case, so the same record could be built two ways and not the third. It now
    lower-cases as they do. `Caa` has public fields and no constructor, so the struct can still hold
    a tag in either case; its equality ignores the case of the tag, which keeps
    `from_data(to_data(x)) == x` and is how RFC 8659 section 4.1 matches tags. Rejected: only a
    clearer error text, which leaves the three paths disagreeing.
85. **Several zones of one name are a `Config` error in every client, and no client picks one.**
    Decided by the maintainer on 2026-11-24. Sections 3.8 and 11.3. The clients that look a zone up
    by name answered the same situation with three kinds (`Config` in VK Cloud, Yandex Cloud, Route
    53 and Google Cloud DNS; `Protocol` in Cloud.ru; `Rejected` in nic.ru), and two chose silently:
    Selectel v2 took the first listed zone when the project held several or none, Cloudflare the
    first active one. An application cannot repeat its way out of the situation and the provider did
    nothing wrong, so it is `Config`: what has to change is which zones the credentials see, or the
    setting that selects one (`hosted_zone_id`, `managed_zones`, `zone_ids`, the Selectel project).
    The rules that decide without guessing stay: a zone of the token's project before zones of other
    projects (Selectel v2), a public zone before private ones (Route 53, Google Cloud DNS, Yandex
    Cloud), an active zone before inactive ones (Cloudflare). Porkbun keeps `Protocol` for two
    domains in the answer to an exact-match request, which its specification rules out. Rejected:
    `Protocol`, which says the provider's answer is wrong; a new error kind, which no application
    would handle differently from `Config`.
86. **RFC 2136: every address of the server gets a share of the connect timeout.** Decided by the
    maintainer on 2026-11-24. Section 11.3. The addresses of the server's name were tried one after
    another under one bound, so a first address that silently dropped the attempt (an IPv6 address
    without a route, for example) took all of `connect_timeout` and a reachable second address was
    never tried, on every attempt. An address now gets the time left divided by the addresses left.
    The first of `n` addresses has `1/n` of the timeout where it had all of it; a server that needs
    longer is given a longer `connect_timeout` or its IP address. Rejected: racing the addresses
    (RFC 8305), which opens connections that are then thrown away and is more than one exchange per
    attempt needs; a fixed per-address timeout, which is one more setting and does not adapt to the
    number of addresses.
87. **RFC 2136: the size limit of a zone transfer is a setting, `max_transfer_mib`.** Decided by the
    maintainer on 2026-11-24. Section 11.3. The bound of 64 MiB on the wire was a constant: an
    application with a larger zone could not list it, and one that wanted to bound what a server
    makes it hold could not lower it. The setting is 1 to 1024 MiB with 64 as the default, so stored
    configurations behave as before; the bound on the decoded records stays four times the limit,
    one number for both, since the ratio is a property of the format. Rejected: separate settings
    for the decoded size, the message count and the deadline factor, which no application has asked
    for and which interact (a limit on decoded size below the wire limit makes the wire limit
    unreachable).
88. **OVHcloud: the records of a read are fetched four at a time.** Decided by the maintainer on
    2026-11-24. Section 11.3. The API lists identifiers only, so a read of N records is N + 1
    requests, and they were made one after another while the name lock was held: a zone listing of a
    few hundred records took as many round trips in a row. Four requests are now under way at a
    time, in the order of the listing, joined inside the operation's future so that cancellation,
    the name lock and the per-call record of what was sent work as before. Four is the client's own
    number: the sources the client is built from state no rate limit, and a handful of parallel
    requests is what a few clients of one account would send anyway. The cap of 1000 records stays.
    Rejected: tasks (a `JoinSet`), which outlive a dropped operation and report to no call;
    `futures-util`, which only the inspector depends on, for one bounded join of a few lines; a
    setting, until someone needs another number.
89. **The inspector's public types can all gain fields, and its error says whether a repeat can
    help.** Decided by the maintainer on 2026-11-24. Section 8.2. `Question` and `Expectation` were
    exhaustive on purpose, as two-field values an application writes down; the variants of
    `InspectorError` and `Answer::Records` were simply not marked. Each of them would have made a
    new field (a query class, an option of one expectation, the resolver an error came from, a flag
    of an answer) a breaking change, in the one part of the crate that is still growing.
    `Question::new` and `Expectation::new` already existed and stay the way to build them;
    `Answer::records` is added so that an application's test of its own code can still build an
    answer. `InspectorError` gets no constructors: only the inspector produces it, and its `Timeout`
    carries a `Report`, which has none either. `InspectorError::is_retryable` puts the rule an
    application otherwise copies from the documentation in one place; for `Timeout` it reads the
    report, because a wait over a server that cannot be asked fails the same way however often it is
    repeated. The other public types of the inspector were already `#[non_exhaustive]`; the variants
    of `Answer`, `Condition` and `NsDiscovery` that carry one value, and `NotAsked`,
    `AddressRefusal` and `IpFamilies`, stay as they are: what is added to one of those is a new
    variant, which the enums already allow. Rejected: an `InspectorErrorKind` beside the enum, which
    five variants do not need.
90. **A configured address no query can be sent to is a `Config` error.** Decided by the maintainer
    on 2026-11-24. Section 8.3. A resolver or static name-server address with port 0, the
    unspecified address or a multicast address was accepted, and the mistake showed only as
    questions that failed or timed out. These three are refused at construction, since none can be
    the address of one server. The addresses stay the application's choice otherwise: loopback,
    link-local and private addresses are accepted, and the address policy of discovery is not
    applied to them. Rejected: applying that policy to configured addresses, which would refuse the
    local resolver and the internal name server the lists exist for; refusing the limited broadcast
    address and the reserved blocks as well, which nobody types by accident and which the three
    checks do not need.
91. **A question is sent a second time over UDP, without EDNS, at half of `query_timeout`.** Decided
    by the maintainer on 2026-11-24. Section 8.4. One datagram per question made a lost datagram,
    and a server or firewall that drops queries with EDNS without answering, a `Timeout` after the
    whole `query_timeout`; only `wait` asked again. The second datagram is the one the `FORMERR`
    rule already sent, now also sent on silence, so a question stays at most three network exchanges
    and every bound of section 8.8 holds as before. It has no EDNS because that is the one cause of
    silence a second datagram can do something about; the price is that an rrset between 512 and
    1232 octets takes a TCP exchange when its first datagram was lost. It leaves from the same
    socket: a second socket would be a second descriptor for each of up to 128 questions in flight,
    and guessing one of two IDs on one port is as hard as guessing one of two port and ID pairs.
    Rejected: a setting for the moment or the number of datagrams, which nobody has asked for and
    which would make the bounds of a round depend on it; more datagrams with a growing pause, which
    is load on servers the application does not run; taking a `FORMERR` that arrives after the
    second datagram for the answer, which would report a server that only lacks EDNS as failed.
92. **The CNAME quorum asks every resolver at once and counts the answers in the order of the
    configuration.** Decided by the maintainer on 2026-11-24. Section 8.7. Asked one after another,
    every resolver that did not answer ahead of the quorum added a `query_timeout` to the lookup, up
    to 16 of them, for each link of a chain. All questions now start together, so a lookup takes at
    most one `query_timeout`. The answers are counted in the order of the configuration, a resolver
    only once every resolver before it is known, so the result is the one the sequential lookup gave
    for the same answers and does not depend on which resolver is fastest. Rejected: counting in the
    order of arrival, which returns sooner behind a slow first resolver but lets the same answers
    produce a target on one run and a disagreement on the next, and lets whoever answers fastest
    choose the two votes that count; waiting for every resolver and requiring that no two votes
    differ, which is also independent of the order but makes every lookup as slow as the slowest
    resolver and lets one more resolver in the list turn a quorum into an error; asking only as many
    resolvers at a time as votes are missing, which brings the added timeouts back. The price is one
    question to every resolver per lookup instead of, usually, two.
93. **An unusable CNAME answer from one resolver ends the lookup.** Decided by the maintainer on
    2026-11-24. Section 8.7. An answer that cannot be read, or that holds two targets, could be
    passed over like a timeout, and the remaining resolvers could still make a quorum. It is not: a
    malformed answer can be a sign of tampering, and failing closed is the safe reading for a lookup
    that decides where a challenge is published. The effect is on availability only: the lookup
    fails, with an error that names the resolver, until that resolver answers properly or is taken
    out of the configuration. As for a vote, the answer ends the lookup when it is counted, that is
    when no quorum is complete before it in the order of the configuration; behind a complete quorum
    it is not looked at, as before, when that resolver was not asked. Rejected: ending the lookup on
    such an answer wherever it stands in the list, which would make the result depend on whether the
    answer arrives before the quorum is complete. Which answers count as ones that cannot be read is
    decision 100.
94. **A panic in a mock is answered `500`, or SERVFAIL by the two DNS servers, not with a closed
    connection.** Decided by the maintainer on 2026-11-24. Section 12.1. A panic in a route handler
    of a provider mock, or in the hook or the predicate of a fault, ended the task of the
    connection: the client saw the connection closed without an answer and the request log kept no
    status, which is what the fault that drops a connection produces on purpose. A test of how a
    client handles a lost connection, or any transient failure, could therefore pass because the
    mock was broken. The harness in front of every route catches the panic, answers `500` with a
    fixed body that names the cause and records the status; the injected fault is unchanged. The
    panic is caught where the future of the request is polled, in the task of the connection, so a
    canceled request still cancels its handler. The first implementation covered that harness only.
    The RFC 2136 mock and the DNS server of the inspector tests are servers of their own, and a
    panic in them still ended the task without an answer, which is what their faults for a lost
    reply produce. Both now catch a panic of the code that handles a request and answer SERVFAIL for
    the query or update at hand: the RFC 2136 mock signed with the request's key when it knows it,
    with the RCODE in its list of messages; the DNS server with the query's ID and question. No
    answer is given where none can be built: a request that cannot be read again. The two proxies
    are left as they are, stated in section 12.1: they run no code a test supplies and have no
    message of their own to answer with once they relay. SERVFAIL names no cause the way the body of
    the `500` does and is also an answer a test can inject, so the panic message in the test output
    is what tells them apart; an answer in place of silence is what the decision asks for. Rejected:
    `tower-http`'s `CatchPanicLayer`, a new dependency for some twenty lines; running each handler
    as a task of its own and reading the panic from its join error, which lets a handler outlive a
    request the server has dropped; closing the connection and only marking the log entry, which
    leaves the client's error as it was.
95. **Dropping a DNS, RFC 2136, proxy or SOCKS mock closes its open connections.** Decided by the
    maintainer on 2026-11-24. Section 12.1. These four servers closed only their listening sockets
    when dropped; a connection already accepted, and a UDP answer in progress, ran as a detached
    task with the mock's state until the client closed its side. A dropped proxy kept relaying, and
    a dropped mock still applied an update that a fault was delaying. Each accept loop now owns the
    tasks of its connections in a `JoinSet`, which aborts them when the loop ends, and a relayed
    connection copies both directions in one task instead of two. The drop therefore is the end of
    everything the server does. Rejected: a shutdown signal that every connection loop selects on,
    which has to be threaded through every await of every loop and is easy to miss in a new one;
    letting a connection finish its current message first, as the HTTP server does, which keeps a
    stalled or delayed connection alive for as long as the fault says.
96. **The mock crate has one cargo feature per provider mock, and all of them are on by default.**
    Decided by the maintainer on 2026-11-24. Section 12.1. `zonewright-mock` had no features: every
    test build that depended on it compiled all twenty-four provider mocks with `axum`,
    `hickory-proto`, `aws-lc-rs` and `roxmltree`, also a build that tests one client or only the
    inspector. Each provider mock is now behind a feature named as the provider's feature in
    `zonewright`; `http` holds the HTTP server the mocks share and the echo server, `dns` the DNS
    server and the link, `proxy` the two proxies; and every dependency except `tokio` is optional
    behind the features that use it. `all` enables everything and is the default, unlike the
    features of the crate itself (decision 6): an entry in `[dev-dependencies]` written for 0.2
    keeps compiling, and the cost of the default is build time of tests only. `http` is a public
    feature because `MockServer` is what an application writes a mock of its own on. The two proxies
    share one feature: the tests of a proxy setting use both, and the SOCKS5 proxy has no dependency
    of its own to leave out. Rejected: no default features, as in the crate, which breaks every
    existing test build for a saving its owner can have by writing `default-features = false`;
    private features for the dependency groups, as in the crate, which a feature table of this size
    does not need; naming the mock features `zonewright` needs per test target, which is a second
    list to keep in step with the gates of the test files.
97. **A provider's client stays self-contained: no broad extraction of shared helpers from the
    clients.** Decided by the maintainer on 2026-11-24. Sections 5.7 and 10. The clients repeat one
    another in places: the bounds of the TTL setting, the form of a name relative to its zone, the
    reading of a list page and of an error body, the steps after a refused create. Drawing such code
    out of the twenty-four provider directories into common helpers was considered and declined. A
    client is written against the sources of one provider and is checked against them alone (hard
    rule 3); code shared by clients whose APIs only look alike ties them together, so that following
    one provider's observed behavior means changing a helper the others depend on. It also goes
    against the layout, in which a provider developer needs no shared file and the conformance scans
    read a provider's own directory (section 10). Shared is what is the same by construction, not by
    resemblance, and that is the state of the code today: the transport with the helpers of section
    5.7 (the token cache, the Keystone exchange, request spacing, the poller, the page loop, the
    zone-ID cache), the value and record layers (`values.rs`, `rrsets.rs`), the record model with
    its TXT dialects, the scrubber, and since decision 71 the parser of stored configuration
    (`providers/stored.rs`) and `ZoneCache::forget`; `providers/gcore_shared` serves Gcore and
    EdgeCenter because their API is one. A further shared helper is settled one at a time, before
    the provider work that needs it goes on (section 10), never by a sweep over the clients.
    Rejected: extracting the TTL validation, the relative-name helpers and the handling of answers
    from every client, which changes every provider directory at once, risks regressions in clients
    that no live run covers, and changes no behavior.
98. **Every kind of error a call returns says whether the call may have changed the provider's
    state.** 2026-11-24. Sections 2.9 and 5.3. Decision 73 gave the flag to `Transient` and
    `Protocol` and let every other kind answer `false`, with one stated exception, a write of
    several requests refused part-way. A review of the code found that the call's own record
    contradicts that `false` in more cases: an idempotent delete whose first attempt gets no answer
    and whose repeat is answered 429, 401 or 403; a 3xx answer to a request that changes state,
    which the transport returns as `Rejected`; a call stopped by a refused certificate or by the
    proxy after a request that was applied. `false` is documented as certainty, and a rule with
    exceptions to remember is not one an application can build a cleanup on. Every variant a call
    can return now has the field `maybe_applied`, `Call::settle` sets it from the call's record
    whatever the kind, and the transport sets it on every error it returns for a request of which an
    attempt may have been applied. `NotCompiled`, the error of building a client, has none. The
    variants are `#[non_exhaustive]`, so the field breaks no build; it is added in the release that
    introduces the flag, before any application relies on `false` for the other kinds. Two
    consequences are accepted: an error the API of Beget, reg.ru or nic.ru states in a 200 body, a
    refusal included, says `true`, and so does a provider-side operation reported as failed after
    the write was accepted, because the record is the transport's and neither case has a source that
    says nothing was changed. Rejected: leaving the pre-request kinds (`Config`, `Unsupported`,
    `UnsupportedRecordType`, `NameOutsideZone`) without the field, which rests on no client ever
    deciding one of them after a request and is untrue for a refused certificate; a second error
    type that wraps the kind and the flag, which changes every signature for the same information.
99. **A provider's answer is read as before 0.3.0: there a closing quote ends its field whatever
    follows.** 2026-11-24. Sections 4.1, 4.4 and 4.9. Decision 82 was made for text an application
    passes in. Its first implementation applied the rule to the clients as well, because they read a
    provider's text with the same parser (`RecordData::from_provider`, the `Presentation` and `Auto`
    dialects, and direct calls in several clients): a TXT record that a provider returns as quoted
    strings with nothing between them stopped being a value and became non-canonical data, which
    `add_txt_value` puts a duplicate next to and `remove_txt_value` answers `NotPresent` for. No
    source says which providers answer in that spelling, a long TXT value is where it is most
    likely, and a stricter reading of provider answers was not what the maintainer decided. The
    parser therefore has two readings that differ in this one rule. The strict one is the public
    API. The provider reading is the tokenizer of 0.2.3 unchanged, behind the crate-private
    `RecordData::parse_provider`, and every client parses provider text through it, so each client
    reads a provider's answer exactly as 0.2.3 did, including the two (Yandex Cloud, and Route 53 at
    record level) whose own rule refuses strings with nothing between them. Rejected: one strict
    reading for both, which changes what is read from providers on a guess; relaxing the public
    parser again, which undoes decision 82; a setting, which asks the application a question about
    the provider's API that the crate cannot answer either.
100.  **An unreadable CNAME answer is one the transport took for the answer and could not decode;
      what it ignores, asks again for, or is refused by is a missing vote.** 2026-11-24. Section
      8.7. Decision 93 was recorded against code in which it could not take effect. A message that
      does not decode and a CNAME record with malformed RDATA both became `Answer::Failed`, which
      the lookup read as a missing vote, like a timeout; the branch that ended the lookup needed a
      CNAME whose name has no text form, which the transport does not produce (section 8.5). Two
      resolvers that agreed therefore outvoted a third that answered nonsense. The transport now
      reports an answer that arrived and could not be read as a failure of its own, the
      classification marks malformed RDATA of a record it had to read the same way, and the lookup
      ends on either with an error that names the resolver. The line is drawn where the transport
      takes a message for the answer: from the queried address with the ID of an open query over
      UDP, on the connection of the query over TCP. Such a message that does not decode, a UDP one
      over 4096 octets, an answer section that is not what the header announces and a CNAME record
      of the asked name with malformed RDATA are unreadable. A timeout, a network error, a response
      code other than NOERROR and NXDOMAIN, a TCP answer that is truncated or does not carry the ID
      and the question of its query, and an NXDOMAIN answer that holds the CNAME stay missing votes.
      The distinction reaches the lookup beside the public `Answer` and not in it: `observe`, `wait`
      and `query_server` report `Failed` for all of these as before. Rejected: ending the lookup on
      every `Failed`, which would turn a resolver that is down or refuses into a failed lookup and
      undo what asking all resolvers at once bought (decision 92); counting a datagram the transport
      ignores, which lets a sender off the path end a lookup without guessing an ID; counting a TCP
      answer that is truncated or for another question, which was decoded and is not an answer to
      the question, so that "cannot be read" would stop meaning what it says; a new variant of
      `Answer`, a change of the public type for a distinction one caller needs.
101.  **One poll of a provider-side operation is one status request.** 2026-11-24. Section 3.7. The
      status request is a `GET`, and the transport repeated it like any idempotent request: up to
      three requests in one poll, with a sleep of up to 30 s before each repeat when the answer
      stated a wait. The bound that decision 72 and the rustdoc of the five polling settings state
      (59 or 119 waits of at most 30 s, 29.5 or 59.5 minutes) counted the poller's waits only, so
      under sustained throttling an operation could take three times as long and send three times
      the status requests. The five clients now send the status request once (`Request::look`), and
      the poller, which follows a throttled or lost poll with the next one since decision 72, is the
      only place that waits for the status request. (A poll that has to renew the client's token
      also makes the token exchange, which the transport repeats like any idempotent request;
      section 3.7 counts it.) Rejected: stating the larger bound, which keeps two layers that each
      wait for the same answer; a setting, for a choice no application has a reason to make
      differently.
102.  **A signed JWT is valid for 55 minutes, inside the documented hour.** 2026-11-24. Sections 11
      and 13.4 (item 41). Yandex Cloud and Google Cloud DNS sign a JWT for every token exchange,
      with `iat` from the host's clock and `exp` an hour later, the longest lifetime both services
      document. On a host whose clock runs ahead of the service's, `exp` then lies more than an hour
      after the service's own time, and whether a service refuses that is not documented. The
      lifetime is now 3300 seconds: a host clock up to five minutes ahead keeps `exp` within the
      hour of the service's time, the JWT is used once and at once, and nothing is sent that the
      documentation does not allow. `iat` stays the host's time. Rejected: setting `iat` back, which
      sends a claim the documentation does not describe and waits for the live run of item 41;
      keeping the full hour, which spends the allowance on nothing.
103.  **The PEM armor of a signing key is read by the crate.** 2026-11-24. Section 6. Yandex Cloud
      and Google Cloud DNS read an RSA key from PEM. `rustls-pki-types` 1.16.0, which read it,
      collects the base64 text of a section in buffers it drops without wiping, so the key stayed in
      freed memory in base64 after the client was built. `rsa_pem.rs` now finds the section and
      decodes it itself, into zeroizing buffers allocated once at their final size, with the rules
      of the reader it replaced (labels, text outside a section, whitespace in the body, missing
      padding) and the same `KeyError` results, with one difference: a section of another label is
      skipped without decoding its body, where a body that was not base64 failed the whole read. The
      residue that remains is `serde_json`'s scratch buffer for the escaped `private_key` string of
      the credentials JSON, stated in section 6. The reader is `http/pem.rs`, and the key of a TLS
      client certificate is read by it too (2026-11-25). Rejected: accepting the residue as a limit
      of `rustls-pki-types`, when the reader is a few dozen lines; a JSON parser of the crate's own
      for the credentials, to remove the last residue, which is far more code to keep correct than
      the gain.
104.  **A `key<number>` parameter carries wire-form octets for every key.** 2026-11-24. Section 4.6.
      Text parsing read `key3=443` as `port=443`: the value after `key<number>` of a key RFC 9460
      names was read in that key's presentation syntax, while a typed `SvcParam::Other` with the
      same key number was decoded from wire form. RFC 9460 section 2.1 says a parameter in the
      `keyNNNNN` form "SHALL be parsed as specified above, and the decoded value SHALL be used as
      its wire-format encoding", so the opaque spelling `key1=\002h2` of `alpn=h2` was read as an
      identifier of three octets and never compared equal to what the inspector saw. The value of a
      `key<number>` parameter is now its octets for every key number, decoded like the typed form; a
      named key keeps its presentation syntax. Rejected: keeping the named reading for defined keys,
      which departs from the RFC for the one spelling it defines for any key.
105.  **An rrset with no published record is new for its TTL.** 2026-11-24. Section 3.6. A
      `set_rrset` without a TTL keeps the TTL of an existing rrset and gives a new one the client's
      `ttl` setting. A set whose records were all disabled was reported `Created`, but the whole-set
      path wrote it with the disabled records' TTL, and the per-record path created the new records
      with the setting while a record it enabled kept its own TTL, so one rrset got two TTLs.
      "Existing" now means published, as it does for the outcome: such a set gets the setting in
      both shapes, the records it enables included. A per-record client that reports disabled
      records states its setting to the layer (`PerRecord::ttl_setting`); none does today, and
      Selectel v2, Gcore and EdgeCenter, the whole-set clients that report them, change what they
      write. Rejected: keeping the disabled records' TTL for the whole set, which makes the TTL of a
      new set depend on records that are not published and that the caller never saw.
106.  **A referral from a resolver is a failure of that resolver.** 2026-11-24. Sections 8.3 and
      8.4. A resolver is asked with recursion desired. One that answers with a referral (no answer,
      NS and no SOA in the authority section, no AA) did not recurse, and the inspector read that
      reply by its content, as NODATA. Name-server discovery took it for an answer that the NS name
      has no address, listed that name server as not asked and cached the result, without asking the
      next resolver; the CNAME lookup counted it as a vote for "no CNAME". Such a reply is now
      `Answer::Failed`, so discovery asks the next resolver and the lookup passes the resolver over.
      A referral with AA is read by its content, as from a name server. Rejected: keeping the
      reading by content, which lets one misconfigured resolver make a name server disappear for the
      length of the cache; treating it as `NotAuthoritative`, a kind that means a name server
      queried as authoritative.
107.  **OVHcloud: a record write has an unknown outcome by the rule of `maybe_applied`.**
      2026-11-25. Sections 5.3 and 11. The client owes a second refresh for a record write the
      provider may still apply after the operation's own refresh. That judgment was the client's
      own: a write failed without being refused, by the kind of its error, and every delete that did
      not end in a success or a 404, since the transport may have repeated it. Section 5.3 makes the
      transport report, per request, whether one of its attempts may have been applied, and that
      report sets `Error::maybe_applied`. The two judgments of one request disagreed: a redirect in
      answer to a create was certain for the refresh rule and possibly applied for the transport,
      and a delete refused on its only attempt was unsure for the refresh rule while the transport
      reported that nothing of it was applied. The write is now unsure when the transport reported
      it as possibly applied and its last answer was not a success or a 404 (after either, a late
      attempt of the same delete finds nothing), or when its future was dropped in flight. An unsure
      write is thus always one the transport reported to the call, and a failed call that holds one
      says `maybe_applied`. Rejected: keeping both rules, which tell the caller and the refresh rule
      different stories about the same request.
108.  **The future of an operation holds its work once, and `AnyProvider` erases it once.**
      2026-11-25. Sections 2.6 and 5.6. A layer that runs an operation's work (the operation event,
      the record of applied writes, the scoped value, the page loop, the poller) takes what builds
      the work's future, a closure, never the future: an `async fn` keeps its arguments in its state
      apart from the places they are moved to, so a future taken by value is held twice, and three
      such layers made the future of a call four times its work in 0.3.0. The innermost layer builds
      the future into one local pinned with `std::pin::pin!` and polls it through
      `std::future::poll_fn`, which needs neither `unsafe` code nor a pin-projection crate.
      `AnyProvider` is the one point where an operation's future is type-erased: the `match` sits in
      a non-async function and each arm returns `Pin<Box<dyn Future<Output = …> + Send + '_>>`. The
      poll frame of an `AnyProvider` method then no longer reserves room for every provider's future
      in a debug build (0.9 MB with 24 providers in 0.3.0), and the public future's type ends at the
      box, so proving an application's future `Send` does not descend into the clients. The cost is
      one allocation per operation, which makes network requests anyway. This erases the future, not
      the provider: the set of providers is still dispatched through the enum, the `Provider` trait
      keeps its native `async fn` methods, and a client called directly gets no box. Tests hold the
      sizes, a 512 KiB stack for an add and remove in a debug build, and the `Send` proof under the
      default recursion limit. Rejected: raising the recursion limit or asking applications to box
      the calls, which moves the defect to every caller; a hand-written future with a pinned field,
      which needs `unsafe` or a new dependency. Amended 2026-12-08 (the review of the stop): two
      more boxes. Every method of `Stoppable` (section 3.9) boxes the client's future, and the
      nic.ru client boxes the work of each call inside `tracked`. The same limit also bounds the
      layout of an application's future, where going past it is a hard error on stable compilers
      ("queries overflow the depth limit"), not a warning: a nic.ru write through the view awaited
      in one `async fn` of an application needed a depth of 130 against the default 128, and so did
      the reads and writes of a nic.ru client called directly joined in a generic `async fn`. The
      nic.ru box is what makes every client fit (a limit of 96 in that shape, with or without the
      view's box); `tests/future_depth.rs` holds it to the default limit. The view's box keeps the
      view from adding size or depth of its own whatever the client, for a client that grows;
      `tests/future_size.rs` holds the view's futures to 512 bytes, which only a box allows. No test
      of depth holds the view's box: a test double deep enough to need it meets the limit of its own
      `Send` proof, or has its layout computed from its own body first, before the view's layers
      could count (tried with nested `async` blocks and with generic `async fn` chains). The cost is
      one allocation per call of the view and per call of the nic.ru client, which sends at least
      one request. Rejected: boxing in the operation event of every client, which would allocate for
      the clients that have the room.
109.  **A list of name servers has a source, and a check can be pinned to one list.** 2026-12-06.
      Section 8.11. `Inspector::discover` returns a `Discovery`: the zone, the servers and an
      `NsSource` (`Static`, `Recursive`, `Iterative`); `observe_at` and `wait_at` ask exactly the
      servers of one such value, without a discovery and without the cache; `Report::source` repeats
      the source. Asked for by an application that shows a person where the rows of a zone check
      came from and reads all rows of one check from one place. `Discovery` has private fields and
      no constructor, so the only lists an application makes up are static ones and
      `accept_static_without_aa` keeps reaching those alone. Everything is additive: `observe`,
      `wait` and `name_servers` are unchanged. Rejected: a session type that owns the list and
      repeats every method; a source on each `NameServer`, where a static server has none to tell.
110.  **One deadline for several calls is a view of the inspector, `Within`.** 2026-12-06. Section
      8.11. `Inspector::within(budget)` gives every call made through its result the same deadline:
      discovery, questions, and the links of a CNAME chain (`Within` implements `CnameLookup`). The
      deadline reaches the one place where a question is sent, so a question it cuts is
      `Answer::Timeout` and the rows answered in time are kept; a discovery it cuts is
      `NoNameServers` with the cause `DiscoveryFailure::TimedOut`. The budget is a `Duration`
      (decision 7 of `AGENTS.md`'s list: only `std::time` in the public API). Rejected: a field in
      `InspectorConfig`, since a budget belongs to a check and one inspector serves many; a
      parameter on every method, a breaking change to each; leaving it to a timeout the application
      wraps around its calls, which loses the rows that were answered.
      `InspectorError::NoNameServers` gained the field `cause`, which its `#[non_exhaustive]`
      allows.
111.  **Discovery from the root is a third `NsDiscovery`, and the crate does not fall back to
      resolvers on its own.** 2026-12-06. Section 8.12, open point 5.
      `NsDiscovery::Iterative(roots)` follows the delegations from the root hints, which are a
      setting with the IANA list compiled in as `ROOT_SERVERS`; `Recursive` stays the default. The
      zone's own NS set, given with authority, is preferred, and the delegation's NS names are used
      when no delegated server gives it, so that a zone whose servers do not answer is a list of
      rows that say so. Glue only shows the way: it is taken for names at or below the referring
      server's cut, in the configured families, through the address policy, and never becomes a
      server of the result. When no root server gives a usable answer the error says so
      (`RootUnreachable`) and the application chooses what to ask instead. Rejected: a fallback to
      the resolvers inside the discovery, which would return a list found another way than
      configured under the same call, mix two sources in one check, and send zone names to the
      default public resolvers on behalf of an application that chose the root to avoid exactly
      that; a priming query and a cache of delegations across discoveries, for a discovery of about
      ten questions whose result is cached; questions in parallel, where each step depends on the
      last.
112.  **What a build with `inspector` alone holds is a promise with a test.** 2026-12-06. Section
      9.5. No HTTP stack, no TLS stack and no provider code, checked by a test that reads
      `cargo tree`; and a caret requirement on `hickory-proto`, so that an application on the same
      release line resolves one copy, checked by a test that reads the manifests. Rejected: a gate
      command in the documentation only, which is run when somebody remembers it.
113.  **The number of attempts of a request is not a setting.** Decided by the maintainer on
      2026-12-05. Section 5.3. An application asked for `ContextOptions::max_attempts` to align the
      crate with its own deadlines, found no recorded decision, and asked for a caller-supplied TLS
      configuration as well; it withdrew the second request (decision 66). The first was declined by
      this decision, which the application accepts; it is not implemented. The bound stays a private
      constant of the transport (three attempts, counting the first, for idempotent requests only).
      An application bounds a call from outside: `connect_timeout` and `request_timeout` bound each
      attempt, and its own timeout around the call bounds the whole (see the decision on
      `cancel_safe` below before dropping a call). Amended on 2026-12-08 (decision 137): it can also
      bound the call from inside, with a `StopSignal` and its deadline given to a `Stoppable` view;
      the number of attempts stays a constant, and a stop cuts the waits between them. The rustdoc
      of `ContextOptions` says what is and is not adjustable; the TLS configuration is the other
      thing that is not (decision 66).
114.  **The crate does not say whether a dropped or expired write is still in flight.** 2026-12-06.
      Sections 2.6 and 3.2. Asked for by an application whose ACME rows stay due for an hour after a
      call it gave up on. Not implemented: a client keeps no record of its calls, the crate persists
      nothing (`AGENTS.md`, out of scope), a dropped future has no state left to ask, and what a
      provider is still doing with a request it received is not something every API reports; a
      registry of calls in the `Context` would answer for one process only and would have to guess
      for a write whose answer was lost. What an application does instead is in the rustdoc of the
      `Provider` trait and of `Error::maybe_applied`: it does not drop the call but runs it in a
      task and waits for the task, or it reads the rrset and repeats the write, which reads first
      and converges (section 3.2). Rejected: a `Context` method that lists calls in flight, for the
      reasons above. Amended on 2026-12-08 (decision 137): a call stopped with a `StopSignal` is not
      dropped, so the question does not arise for it: it returns only after the write in flight was
      answered, and `Error::Stopped` carries `maybe_applied` like any error. What a dropped call
      leaves stays unknown as before.
115.  **Cross-field rules of a configuration are a list in `ProviderMeta`.** 2026-12-06. Section
      2.5. `ProviderMeta::constraints` is a list of `FieldConstraint`: `ExactlyOne`, `AtLeastOne`
      and `AllOrNone`, each over field keys, settings and credentials alike. Declared for Selectel
      v2 (`project_id`, `project_name`: exactly one), Yandex Cloud (`folder_id`, `zone_ids`: at
      least one; the client accepts both together) and reg.ru (`tls_cert_pem`, `tls_key_pem`:
      together or not at all); these are all the rules over two or more keys that a client's
      validation has. A key is given when it has a value other than `null`; an empty `zone_ids`
      document counts as not given, which is how that client reads it. A conformance test builds
      every client with every combination of a constraint's keys and holds the declaration to the
      result. `FieldConstraint::holds` and `ProviderMeta::violated_constraints` are the check a form
      makes. Not expressed, because they are not rules over which keys are given: DNSimple needs
      `account_id` with a user token, which only the API can tell from an account token; OVHcloud's
      `base_url` replaces `endpoint`, whose value is then not read; the RFC 2136 `server` must be a
      loopback address when the context is `loopback_only`. Rejected: a group name on `ConfigField`,
      which says that fields belong together but not how; a JSON Schema of the configuration, a
      second description of what the types already state, in a language most forms would have to
      interpret in full.
116.  **A field that takes a JSON document has the kind `FieldKind::Json { shape }`.** 2026-12-06.
      Section 2.5. The kind tells a generated form to offer a multi-line input and lets it check
      that the text parses and is an object (`JsonShape::Object`) or an object or an array
      (`JsonShape::ObjectOrArray`) before it sends. Five fields have it: Yandex Cloud `zone_ids` and
      `authorized_key`, Google Cloud DNS `managed_zones` and `service_account_key`, acme-dns
      `registrations`. The value is a string holding the document's text, which every one of them
      accepts (a conformance test builds each client that way); where a client also accepts the
      document as a JSON value, its settings type says so. `FieldKind::Multiline` is left for text
      that is not JSON: the PEM fields of reg.ru, which stay multi-line text because a form can do
      nothing more with a PEM block than keep its line breaks. Rejected: a format hint next to
      `Multiline`, which an application that does not know the hint renders as free text, as before;
      a schema of the document, which the help text and the rustdoc of the settings type state for a
      person, and which a form cannot do much with for a key file the operator pastes.
117.  **The bounds of an integer field are exact in an IEEE 754 double.** 2026-12-06. Section 2.5. A
      form generated in a browser reads the metadata as JSON, where a number is a double:
      `i64::MAX`, the former upper bound of DNSimple's `account_id`, arrives as 2^63. Every bound of
      `FieldKind::Integer` lies within −(2^53 − 1) ..= 2^53 − 1 (`FieldKind::MAX_SAFE_INTEGER`),
      checked by a conformance test. Where a client accepts more, the metadata states the bound it
      can state: DNSimple's `account_id` is bounded at 2^53 − 1 in the metadata and in the client's
      validation, which refuses a larger identifier with `Error::Config`; the former bound,
      `i64::MAX`, is no longer accepted, and no real account id is known to reach 2^53. Rejected: a
      string kind for identifiers, which would change what the stored settings hold for `account_id`
      (a number today).
118.  **Two warnings are capability flags: `list_is_transfer` and `cancel_safe`.** 2026-12-06.
      Sections 2.5 and 3.2. `Capabilities::list_is_transfer` is true where `list_rrsets` is a zone
      transfer (RFC 2136), so that an application can warn its operator: a server may log or refuse
      an AXFR. `Capabilities::cancel_safe` is false where dropping a write can leave the zone in a
      state the client then refuses until a person repairs it (nic.ru: staged changes whose origin
      the client cannot show; section 11.3), or leaves behind what a repeat does not look for
      (Timeweb Cloud: the provider's SPF TXT record at a subdomain the call added, when it is
      dropped before the cleanup), so that an application knows not to cancel a call there. Both are
      `bool`, like `atomic_rrset_write` and `asynchronous` next to them, and both are set for every
      provider. `cancel_safe` promises no more than section 3.2 does: at a provider where it is
      true, a dropped write is a write of unknown outcome, and a repeat converges. OVHcloud is
      `true`: what a dropped write leaves there is published by the client's next operation in the
      zone, and nothing is refused. Rejected: an enum of ways a drop can go wrong, with two
      providers to describe; a note in `ProviderMeta`, which an application cannot branch on.
119.  **`Error::detail()` returns the `Detail` of the kinds that carry one.** 2026-12-06. Section
      2.9. `Detail` was public already (it is a field of nine variants and of `ZoneCheck`), so the
      accessor exposes nothing new and is consistent with hard rule 1: the text is the one `Display`
      prints after the kind's prefix, built from a constant or by the client's scrubber. Its rustdoc
      says what the text is not: a stable identifier, or a scrubbed text when the error was built
      outside the crate. The method matches every variant without a wildcard arm, and a unit test
      destructures every field of every variant, so that a new variant or a new field does not
      compile until it is decided whether it is a detail.
120.  **The safe reading of an unknown variant is documented on each metadata enum.** 2026-12-06.
      Section 2.5. `FieldKind`, `JsonShape`, `FieldConstraint`, `TypeSet`, `Preconditions`,
      `TtlSupport`, `ProviderDefaultTtl` and `ValueGuarantee` are `#[non_exhaustive]`, and an
      application cannot construct a future variant to test its wildcard arm. Each enum now has a
      section "Unknown variants" in its rustdoc. In short: an unknown field kind is not rendered and
      its key not sent (for a required field the form cannot configure the provider); an unknown
      type set offers no record-level operation, and the helpers `can_read` and `can_write` avoid
      the question; an unknown TTL support means writing sets without a TTL; an unknown precondition
      or value guarantee is read as the weakest one; an unknown default-TTL level means never
      requesting the provider's default; an unknown constraint is treated as holding and left to the
      client's own refusal; an unknown shape accepts any JSON. Where the enum has helper methods,
      the documentation points at them first: they know every variant of the version they are
      compiled with. The reading of an unknown variant is therefore a rule an application follows,
      not one it can test: the wildcard arm cannot be exercised outside the crate, because no value
      of a variant this version does not have can be built, and the crate has no test of it either.
121.  **What `set_rrset` accepts for TXT is not a capability of its own.** 2026-12-06. Sections 2.5
      and 4.4. `Capabilities::txt_plain_only` describes the TXT value operations. The record level
      has per-client limits, decided by each client's `can_send` after the operation's read. A TXT
      value with a backslash is refused by every client whose flag is true that writes TXT, and by
      DigitalOcean (its API refuses it), reg.ru, Timeweb Cloud, Gandi and Azure DNS, whose flag is
      false; Cloudflare (since 2026-12-06), Porkbun (since 2026-12-07), nic.ru (since 2026-12-07),
      Gcore (since 2026-12-07, its flag now false; EdgeCenter, which shares its code, keeps its flag
      and refuses it), Selectel v2, Yandex Cloud, Yandex 360, deSEC and RFC 2136 write it. Some
      clients have limits on the length or the form of a value as well (Cloudflare: an empty value,
      a control character, text beyond 255 octets that is not UTF-8; Porkbun: an empty value, a
      control character, text outside ASCII that is not UTF-8; nic.ru: an empty value, a space at
      the end, two spaces in a row, a C0 control character or DEL, octets that are not UTF-8, more
      than 32000 octets, since 2026-12-08). They are stated in `PROVIDERS.md` and not in the
      metadata; the rustdoc of `txt_plain_only` now says what the flag tells an application about
      `set_rrset`: where it is true, a TXT value whose canonical text needs a backslash escape
      should be taken as not writable. Left open for the maintainer or the lead: a flag or an enum
      that states the record-level limit exactly needs every client's `can_send` classified, and a
      conformance test that calls it without a network read.
122.  **The zone of a name is read from the answer to `name SOA`; `discover(zone)` does not look for
      the zone.** 2026-12-06. Section 8.13. `Inspector::discover_zone_of(name)` returns a
      `Discovery` whose zone is the apex of the zone the name belongs to, in every discovery mode:
      from the servers the delegations lead to, from the resolvers, or from the servers of the
      static list. It replaces the statement that there is no walking up the labels. The SOA of a
      negative answer names the zone at any depth in one question, and tells a child zone from its
      parent where one server answers for both; the question moves one label up only from a name
      that is a CNAME or whose negative answer carries no SOA, at most 8 times. With a static list
      the zone of a name is what the listed servers say, and nothing is assumed when they say
      nothing. The zone found for a name is cached with the list. Rejected: asking for the NS set of
      each ancestor (a question per label, and wrong where one of them fails); reading the SOA
      beside a CNAME (it can describe the target's zone); a second result type; taking the deepest
      zone cut of the descent for the zone.
123.  **`Inspector::resolve` follows CNAME links at the authoritative servers through
      `dns01::follow_cname`, and reports servers that disagree instead of failing.** 2026-12-06.
      Section 8.14. One walker: the limit and the loop rule are those of `follow_cname`, run over a
      private `CnameLookup` that finds the zone of each name, asks its servers and keeps the rows.
      The result holds every name asked with its zone, source and per-server answers, and how the
      walk ended; everything but an unaskable type is in the result, not in an error, so a chain
      that breaks at its third name still shows the first two. A CNAME is followed when at least one
      server answers it and none names another target; `ChainLink::servers_agree` shows the rest.
      The limit is `InspectorConfig::max_cname_links`, default 8, at most 16. Rejected: a quorum as
      in the resolver lookup of section 8.7, which decides where a challenge is published and fails
      closed, where this call reports; stopping at the first disagreement.
124.  **A wait can run under the deadline of a check, and the report says when the deadline ended
      it.** 2026-12-06. Section 8.11. `Within::wait` and `Within::wait_at` end at the earlier of the
      wait's own timeout and the deadline, with discovery counted against the deadline.
      `Report::deadline_reached` is true when the deadline ended the wait; no round starts at or
      after the deadline, so the rows are never those of a round that could ask nothing, except when
      the budget was spent before the first round. Rejected: a new error variant, since the caller
      holds the same report either way.
125.  **A walk gives up at the root after two silent root servers, and the inspector can remember an
      unreachable root; it still does not fall back.** 2026-12-06. Section 8.12; decision 111
      stands. Asking thirteen silent root hints in turn took longer than the discovery timeout, so a
      root behind a firewall ended as `TimedOut` and never as `RootUnreachable`; two query timeouts
      now give that cause, and a root server that answers something unusable does not count toward
      the two. `InspectorConfig::root_unreachable_ttl`, zero by default, makes the inspector
      remember that failure and fail the discoveries from the root for that long without asking,
      with `remembered: Some(age)` in `NoNameServers`. Off by default because a failed discovery is
      otherwise not cached and a repeat is expected to ask. Rejected: a default of 60 s; remembering
      a discovery that a deadline or the discovery timeout ended.
126.  **Timeweb Cloud has no provider's default TTL: `ProviderDefaultTtl::Absent`.** 2026-12-06,
      decided by the maintainer after the live runs of that day. Sections 2.5, 2.8, 3.6 and 11.3;
      section 13.4, item 25; it replaces what decision 56 says about Timeweb Cloud. A record written
      without `ttl` gets 600 and is listed with 600, and a `PATCH` without `ttl` sets 600 as well,
      so the provider's default is a number a write fills in and no read reports another state.
      `ForNewRecords` let a write ask for the default once and refused the same write afterwards,
      because the read then stated 600; `Requestable` would have sent an update on every repeat and
      reported a change each time. With `Absent` a request for the provider's default is
      `InvalidInput` before any request, every create and update states its TTL, and the `ttl`
      setting is a number whose default is 600. A missing key and `null` keep working and mean that
      600; the stored string `"provider_default"` is `Error::Config`, as for every provider without
      the capability, and is the one thing an application has to change. Rejected: accepting
      `"provider_default"` as 600, which would make the setting accept a spelling the capabilities
      refuse. `ForNewRecords` stays in the public enum without a provider.
127.  **A list taken from the parent's delegation says so and is never shortened; a cached list
      keeps its age.** 2026-12-06. Sections 8.12 and 8.13, after a review.
      `Discovery::from_delegation` and `Report::from_delegation` are true for the list discovery
      from the root returns when no delegated server answers for the zone, so an application that
      requires the zone's own NS set can tell; a delegation from which a referral's reading left
      something out (an unreadable NS value, more than 16 names, more than 8 glue addresses of a
      name and family) is an error instead of a shorter list. A flag rather than a fourth
      `NsSource`: the source says who named the servers, which is still the descent from the root.
      In the cache, a list served for a new name is not stored again and the name's entry takes the
      age of the list, so lookups of new names cannot keep a list alive past `ns_cache_ttl`.
128.  **A server of the root is held to what a root server answers with authority.** 2026-12-07.
      Section 8.12, "What a root server answers with authority", after an application's review of
      the release. From a server of the root an authoritative answer ends the walk only for the root
      or a top-level name, for a name at or below `root-servers.net` (the root servers serve the
      zone of their own names, and discovering the root zone needs it), or when it is NXDOMAIN with
      the root's SOA and no other (the top-level domain does not exist). Anything else is what a
      network that redirects port 53 to a resolver serving local data with AA answers: passed over
      like an answer without AA, and with no usable root answer the walk fails with
      `RootUnreachable`, noted for `root_unreachable_ttl`; no new error variant or cause. It does
      not count toward the two silent root servers (decision 125), because it costs no time. Below
      the root no rule is added: a server is asked only about names at or below its cut, which the
      walk already guarantees, and within its cut a server may serve child zones. Taken on purpose:
      an intercepting resolver's answer for a one-label name is taken; a stub that answers every
      zone with authority can no longer stand in for the root (it is a static list). Not established
      offline, and left as a limit: whether the root servers still serve `arpa`; the rule is not
      widened for it, because resolvers serve private reverse zones as local data. Rejected:
      applying the rule only to the compiled-in root addresses, which keeps a stub root that answers
      everything working but leaves an application's own hints, and every test of the rule, outside
      it; requiring the root's SOA for one-label NXDOMAIN as well, which adds nothing a root server
      would not do. With it, a root server that answers clears a remembered unreachable root, and
      `Inspector::root_unreachable()` reports whether one is remembered.

129.  **Timeweb Cloud: the client deletes no record it did not write, the provider's SPF record
      included.** 2026-12-07, decided by the maintainer. Sections 3.5 and 11.3; it replaces the
      maintainer's decision of 2026-12-06 that the client deletes the TXT record
      `v=spf1 include:_spf.timeweb.ru ~all` the provider puts at every new subdomain. That cleanup
      deleted the TXT records new at the name since a listing read before the subdomain was added,
      so a record another writer added in that moment could be deleted with the provider's, against
      hard rule 2 ("someone else's value is never deleted") and the `ValueGuarantee::PerValue` the
      client declares. Considered and not taken: narrowing the cleanup to at most one new record
      with exactly the provider's text, which still deletes one of two identical records when
      another writer adds the same text in that moment, and keeps a rule with an exception. Now the
      client leaves the provider's record: a create at a name that needs a new subdomain leaves it
      beside the record asked for, an `INFO` event says that a subdomain was added, and an
      application that wants only its own values removes it with `remove_txt_value`. Hard rule 2
      holds without exception. With no cleanup, a call dropped part-way leaves nothing a repeat does
      not settle, so `Capabilities::cancel_safe` is true for Timeweb Cloud. Extended by the
      maintainer the same day: a CNAME at a name that needs a new subdomain is allowed and
      documented. The client creates it as asked and deletes nothing, so the provider's TXT record
      stays next to the CNAME; the API accepts the pair (a probe of 2026-12-06 created and changed
      such a CNAME), the client refuses later writes of that CNAME set, after the read and before
      any write, until the TXT record is gone, and the application removes it with `delete_rrset` of
      the TXT rrset at that name or `remove_txt_value`. A name that begins with an underscore or
      already is a subdomain gets no such record. `live_timeweb_cloud_assumptions` shows the
      sequence through the client.

130.  **A question answered SERVFAIL can be asked again within the round; off by default.**
      2026-12-07. Section 8.6, "Repeating a question after SERVFAIL". Decided by the maintainer: a
      setting, default off, so that existing behavior does not change; during live verification one
      provider's authoritative servers answered SERVFAIL to 10 to 25 percent of the questions, and a
      wait that needs every server to agree in one round kept missing. The design, by the lead
      agent, which the maintainer may overrule: `InspectorConfig::servfail_retries: u8`, default 0,
      at most 3 (`SERVFAIL_RETRIES_CEILING`), a `Config` error above. It applies to the rounds of
      `observe`, `observe_at`, `wait`, `wait_at` and the links of `resolve`, not to discovery (which
      moves on to another server and has its own bounds), the resolvers (whose SERVFAIL is their own
      and may be cached) or `query_server`. Only SERVFAIL is repeated, at once, at the same address.
      The question and its repeats share one `query_timeout` and the deadline of `Within`, so the
      time bounds of rounds, waits and budgets stay as documented; the price is that a repeat after
      a slow SERVFAIL has less time. A repeat without an answer in the time left keeps the SERVFAIL
      in the row. `ServerReport::servfail_retries` counts the repeats of the last round; it is a
      field of a `#[non_exhaustive]` struct, so it adds nothing an application has to change.
      Rejected: a fixed pause before a repeat, which would spend the shared time with nothing to
      show it helps; a full `query_timeout` per repeat, which would multiply the documented bound of
      a round; counting repeats against `max_questions_per_round`, which would make a call near the
      limit invalid with the setting on; a count for `observe`, whose rows are pairs and would need
      a new return type.

131.  **The records a provider adds at a new name are a capability: `provider_added_records`.**
      2026-12-07. Section 2.5. The maintainer decided that a request of an application goes into
      0.4.0: an application (a mail server that creates A and AAAA records for its mail host, and
      CNAMEs) must learn from the metadata, without knowing the provider by name, that Timeweb Cloud
      leaves its TXT record `v=spf1 include:_spf.timeweb.ru ~all` at a name that needed a new
      subdomain (decision 129). The design, by the lead agent, which the maintainer may overrule:
      `Capabilities::provider_added_records: &'static [ProviderAddedRecord]`, empty for every
      provider but Timeweb Cloud. `ProviderAddedRecord` (`#[non_exhaustive]`) states `rtype`,
      `data: Option<&'static str>` (the data in canonical zone-file text, so it compares directly
      with a member of the rrset read at the name, and `Txt::from_data` of that member is what
      `remove_txt_value` takes; `None` where the data is not fixed, meaning any record of the type
      may be the provider's) and `when: AddedWhen` (`#[non_exhaustive]`, one variant,
      `NewSubdomain`, whose rustdoc says what needs a new subdomain at Timeweb Cloud). The safe
      reading of an unknown variant is "records of the provider may appear at any name a record is
      created at: read the name after creating it". The rustdoc tells the application what to do
      (read the rrsets of the name after a create; remove what it does not want with
      `remove_txt_value` or `delete_rrset`) and that the client never removes them. Rejected: a bare
      `bool`, which says that something appears but not what or where, so an application cannot find
      the record without knowing the provider; a call or an outcome that returns the records found
      at a name the client had just created, which changes return types of the record operations and
      cannot tell the provider's record from the same record another writer added in that moment
      (the reason of decision 129), while `get_rrset` after the create gives the application the
      same facts; `RecordData` in place of the text, which cannot be built in a `static`. A
      conformance test pins the values, and a mock-backed test of Timeweb Cloud shows that a create
      at a new name leaves what the capability states.

132.  **A question the host cannot send is reported as `NotAsked::NoRoute`, on request.**
      2026-12-07. Sections 8.4 and 8.6. The maintainer decided that a request of an application goes
      into 0.4.0: with `IpFamilies::Both` on a host without working IPv6, every IPv6 address was a
      failed row and no wait could succeed. The design, by the lead agent, which the maintainer may
      overrule: the transport recognizes a question that cannot be sent by the error of a step
      before anything leaves the host (`EAFNOSUPPORT` opening the socket, `ENETUNREACH`,
      `EHOSTUNREACH` or `ENETDOWN` connecting it or sending the first datagram), never by an error
      after the first datagram, which can follow a question the server received.
      `InspectorConfig::report_no_route` (off) makes such a question of a round
      `Answer::NotAsked(NotAsked::NoRoute)`, a new variant of the existing reason, and with it
      `WaitOptions::ignore_unaskable_name_servers` also leaves out a server none of whose questions
      in the round could be sent; `Report::no_route_ignored` counts them. Rows are per address, so a
      name server reachable over one family counts as asked there. Off, the row is `Failed` with the
      same text as before. Rejected: widening `ignore_unaskable_name_servers` alone, which would
      make waits of applications that already set it succeed where they failed, against its
      documented promise that only servers known to be unaskable before any query are left out;
      making `NotAsked` the default answer, which changes rows the application has accepted; setting
      `NameServer::not_asked` in the row, which would make the row's server differ from the
      discovered one; a mode that probes which families work on the host, which sends traffic of its
      own and guesses from one moment; a dependency on `libc` for `EAFNOSUPPORT`, where the numbers
      per target, taken from `libc` 0.2.191 and the standard library, are a few constants and an
      unknown target falls back to an ordinary failure.

133.  **The error of an unusable root says whether a root address answered unlike a root server.**
      2026-12-07. Section 8.12. A request of an application, into 0.4.0 by the maintainer's
      decision: tell an intercepted root from a silent one. The design, by the lead agent:
      `InspectorError::NoNameServers` gains `answered_unlike_a_root: bool`, true with the cause
      `RootUnreachable` when a DNS message arrived from a root address in the walk that failed at
      the root. Every such message is one a root server does not send, because the walk takes every
      referral toward the name and every authoritative answer a root server gives. Silence, network
      errors and questions that could not be sent leave it false. The remembered failure stores it
      with its time and detail. The wording claims what is seen, an answer unlike a root server's,
      not who sent it. Rejected: a new `DiscoveryFailure` variant, which an application matching
      `RootUnreachable` would stop seeing; a field on `DiscoveryFailure::RootUnreachable`, a unit
      variant of a `Copy` enum whose patterns would break; counting only authoritative answers below
      a top-level domain, which would miss the usual interception, a resolver answering without AA.

134.  **The character-strings of a TXT answer are reported beside the values, and not compared.**
      2026-12-07. Section 8.5. A request of an application, into 0.4.0 by the maintainer's decision:
      see that a TXT value arrived as several character-strings, without touching the record model
      (settled decision 9). The design, by the lead agent: `Answer::Records` (a `#[non_exhaustive]`
      variant) gains `served_txt: Vec<TxtStrings>`, one entry per TXT record of the answer in the
      order served, each with the value and the lengths of its strings; empty for other types and in
      `Answer::records`. `Answer` gets a hand-written `PartialEq` that compares `ttl` and `records`
      and ignores the field, so every comparison an application or a condition makes is what it was,
      and a value read from a provider still equals the inspector's. It covers every call that
      returns an `Answer`. Rejected: a field on `ServerReport`, which leaves `observe`,
      `query_server` and the links of `resolve` without it; a new `observe` that returns rows, which
      duplicates a call for one diagnosis; a derived `PartialEq` that compares the field, which
      would make an answer built with `Answer::records` differ from the one the inspector reads;
      boundaries inside `RecordData`, which settled decision 9 excludes. The price of the
      hand-written `PartialEq`: an `Answer` constant can no longer be used as a pattern. Amended on
      2026-12-08 (decision 138): the maintainer decided that a TXT record that keeps its boundaries
      is a `RecordData` value of the kept reading, the joined form staying the default; the
      `served_txt` of an answer is what an `Expectation` of the kept reading compares with
      (`TxtStrings::strings`), and `Answer`'s `PartialEq` is unchanged.

135.  **Discovery from the root remembers the delegations it follows below the top-level domains,
      and still asks the root first.** 2026-12-07, revised after four reviews and a design of the
      trust rule (2026-12-08). Sections 8.3 and 8.12. A request of an application after the review
      of 0.4.0, for 0.4.1: a check of many names in one zone walked from the root for each. The
      design, by the lead agent: the inspector remembers each cut below a top-level domain that a
      followed referral gave (NS names, glue before the address policy, what was left out), at most
      512, but only when the chain of referrals that produced it consists of glue alone: from a
      server of its top-level domain down to the server that referred to the cut, every server was
      asked at an address that the referral of its own cut gave as glue, none at an address that had
      to be looked up, and none at a root hint address; it keeps the address of the top-level server
      that chain began at. A discovery uses a remembered cut only after its own root referral for
      that top-level domain gives that address as glue; nothing else of the two root referrals is
      compared. Top-level domains, root referrals to cuts of several labels and what lies below them
      are not remembered. A cut is used while younger than 30 s, than the smallest TTL of its
      referral and than `ns_cache_ttl`, and while its basis (the oldest arrival of anything it rests
      on) is younger than 30 s and than `ns_cache_ttl`; use renews nothing; a list or zone of a name
      found through remembered cuts is stamped no later than their basis. A discovery in which a
      root address answers unlike a root takes back what it stored and every cut below a top-level
      domain its root gave it. A remembered cut at which a walk fails is dropped and learned again
      from the parent in the same walk when a server of it was tried (a question went to it, or the
      lookup of its address completed without the nesting limit or the in-progress guard firing);
      not for the call's context (the deadline, the question budget, the nesting limit). Lookups the
      nesting limit stops are made from the outermost walk while a round establishes an address, and
      a failed lookup is not repeated in a discovery. No failure is remembered across discoveries.
      No setting: `ns_cache_ttl` zero turns it off with the list cache. Twenty names of one zone: 63
      questions before, 44 now. Rejected: trusting remembered cuts without asking the root (25
      questions), because a network that starts intercepting DNS would have its answers at
      remembered addresses taken as authoritative for up to `ns_cache_ttl`; asking the root once per
      period, the same window; remembering top-level delegations, which would let what an
      interceptor told one discovery reach later ones; comparing the stored and the current
      top-level delegation as a whole, which let an interceptor that left glue out, or copied one
      server's real glue and faked another's, plant cuts used after the real root was back;
      admitting a cut by its top-level server alone while its chain passed through a looked-up
      address (X1 to X4 of the design of the trust rule: a cut planted through a lookup across or
      within a top-level domain, through a top-level server at a root hint address, and a walk that
      skips the root question that would have shown an interceptor); comparing the name sets of the
      stored and current top-level delegations, which is no part of the argument and costs misses;
      keeping a cut whose servers are silent or whose names no longer have an address, which returns
      a moved zone's old servers for up to `ns_cache_ttl`; repeating a failed walk or lookup, which
      costs silent servers their timeouts twice; retrying a put-off lookup once, which leaves chains
      of five or more lookups without the zone's servers asked; remembering the addresses of name
      servers, which are answers, not delegations; a setting of its own, which would only change the
      number of questions. The maintainer's answers of 2026-12-08 to the questions of the trust
      design: the promise covers an interceptor at the configured root hint addresses only: what it
      said is not used after it through the memory, while lists cached while it was there are kept
      for `ns_cache_ttl`, as in 0.4.0; no hardening by two servers of a parent in 0.4.1; detection
      as section 8.12 states it is accepted as "`RootUnreachable` and `answered_unlike_a_root`
      behave as in 0.4.0". The life of a cut is the maintainer's decision of 2026-12-08, its value
      delegated to measurement: a constant, independent of `ns_cache_ttl` and not a setting, that
      bounds how long a cut a server answering at top-level or zone addresses gave, or a changed
      delegation whose old servers still answer, steers walks, while a burst of checks keeps the
      saving; 30 s or 60 s, whichever the measurement justifies. Measured with the paused clock and
      the default configuration (questions without the memory / with 30 s / with 60 s;
      `the_life_of_a_cut_is_set_by_what_it_saves`): twenty names of one zone at once 63 / 44 / 44;
      the crate's `wait` on the zone for 5 minutes, every 5 s (its default pause), 10, 15, 30 and 60
      s: 127, 67, 47, 27 and 17 under all three, since a wait discovers once; `discover_zone_of` of
      one name polled every 5 to 60 s for 5 minutes 12 / 12 / 12, served by the list cache; a new
      name of the zone every 5, 10, 15, 30 and 60 s for 5 minutes 189 / 139 / 134, 99 / 79 / 74, 69
      / 59 / 54, 39 / 39 / 34 and 24 / 24 / 24; five names of one zone once a minute for 10 minutes
      54 / 42 / 42. Chosen: 30 s. 60 s gains nothing for the crate's wait, for polling one name or
      for checks a minute apart, and at most 5 questions in 5 minutes (3 % of the questions sent
      without the memory at a new name every 5 s, 13 % at one every 30 s) for an application that
      asks a new name of one zone every 5 to 30 s, against twice the window of exposure and of
      staleness. What that bounds, as the maintainer decided on 2026-12-08 after the fifth review,
      without a change of the code: a cut is used for at most 30 s; a list found through it lives in
      the list cache as in 0.4.0, no longer than `ns_cache_ttl` from when the oldest cut behind it
      was learned; so what a server answering at top-level or zone addresses said is bounded by
      `ns_cache_ttl` after it said it, as without the memory
      (`a_list_found_through_a_planted_cut_is_served_no_longer_than_ns_cache_ttl`). Rejected:
      capping such lists at the rest of the cut's 30 s, which in the reviewer's trial cost five
      names of one zone checked once a minute for 10 minutes 90 questions with the memory against 54
      without: more questions than no memory.

136.  **Staged changes are recovered by an explicit call of the application, not by a mark kept as
      data or at the provider.** 2026-12-08, the maintainer's decision on a request of an
      application for 0.4.1 (variant b of three). Section 11.3, nic.ru. An application that is
      stopped while a nic.ru write is between its edit and its commit finds, after the restart, a
      zone that every operation refuses: the mark that said the staged edits were its own was
      process memory. Chosen: `Provider::staged_state` (read only: `has-changes` and this context's
      mark) and `Provider::settle_staged(zone, Resolution)` with `Rollback`, `Commit` and
      `CommitIf(&[StagedChange])`; a capability `staged_changes` says which providers have staged
      state, and elsewhere both calls are `Error::Unsupported` before any request, like any
      operation a client does not offer. Not a no-op: a no-op would report "nothing staged" for a
      provider that never stages, which an application could take for a check that ran; the
      capability lets it skip the call instead. A typed reason on `Error::Rejected`
      (`Error::rejection`, `Rejection`, `#[non_exhaustive]`) tells foreign staged changes, own
      changes of unknown outcome and a conditional commit's refusal apart from an ordinary refusal,
      without parsing text. The decision who owns staged changes after a restart is the
      application's, made from its journal; the crate offers the safe form, the conditional commit,
      which compares the staged zone (record listing) with the published one (latest zone version,
      Docs 4.3; observed on 2026-12-08 to hold what was committed and not what was staged, while the
      current zone file of Docs 4.1.1 held the staged state) and commits only an exact match. Not
      chosen: (a) the mark as data, observed when it changes and restored into a new `Context`: it
      makes the crate's internal state machine (pending, confirmed, unsure) a public, persisted
      format that every later change of the client would have to read back, and a restored mark
      would vouch for staged changes that another writer may have added while the process was down,
      which the conditional commit checks and a restored mark does not; (c) a marker kept at the
      provider: the API has no field for one, a marker record would itself be a staged edit
      published by the next commit of any writer, and the versions list only a date and an address.
      `check` and `list_zones` are declared cancel-safe for every provider by a second flag,
      `check_and_list_zones_cancel_safe`, so that `cancel_safe` keeps its meaning (every call).

137.  **A call is stopped cooperatively at safe points: `StopSignal`, the view `Stoppable`, and
      `Error::Stopped`; the bound is enforced, not computed.** 2026-12-08, the maintainer's
      decisions on the six questions of the design of items 4 and 5 of an application's request for
      0.4.1. Sections 3.7, 3.9 and 11.3. An application that serves nic.ru could not stop a write at
      shutdown: dropping it can leave the zone refused, and the worst case of one write at the
      default settings is minutes. Decided: (1) decision 26 is replaced: the optional cooperative
      deadline and stop are part of the model of calls (decisions 113 and 114 are amended to name
      it); (2) the stop is given through a crate-owned `StopSignal` (a signal, an optional deadline
      as a `Duration`, an optional grace period; clones share the signal) and the view
      `Stoppable<'_, P>`, which implements `Provider` and runs every call of the client under the
      signal; no context-wide stop and no foreign token type; (3) a new error kind `stopped`,
      `Error::Stopped { cause, unsettled, detail, maybe_applied }` with `StopCause`, retryable; (4)
      a grace period, opt-in and unlimited by default: once it has passed after the stop, a settling
      section starts no new request, and a settling cut so leaves `unsettled: true`, which
      `settle_staged` repairs; (5) the guarantee is the enforced bound `D + g + T`, and the table of
      section 3.7 gives nic.ru's bounds exactly and the other clients by shape, computed by a
      private calculator held to the code by request-count tests; no public calculator; (6) at
      nic.ru every error after a rollback that discarded all of the call's own edits says
      `maybe_applied: false`, not only `Stopped`, since that is the truth (a change against 0.4.0,
      in the direction of more certainty). The stop reaches the code of a call through a scope of
      the call's future (`src/stop.rs`, the pattern of `applied` and `scoped`), so no signature of a
      client changes and `AnyProvider` works through the view. A free constructor, not a provided
      method of `Provider`, so that no method name can collide with a trait an application has in
      scope. Rejected: an explicit stop parameter on every method (ten more methods and every
      client's signatures); a stop in `ContextOptions` (no per-call budget, and a context cannot be
      un-stopped); `tokio_util::sync::CancellationToken` in the public API (a foreign type and a
      dependency; the application bridges its own token in four lines); settling on drop (a dropped
      future cannot await, and the crate spawns no task); a hurried mode instead of a grace period
      (it gives no bound the application chooses). On question 5 the maintainer decided further on
      2026-12-08: the other clients get one general formula (section 3.7,
      `steps × (attempts × (pacing + request_timeout) + back-off)`) and no exact table, now or
      later. Reason: once a deadline is enforced, nobody needs the exact numbers, and a table per
      client is a standing maintenance cost (a chain and a request-count test per client and
      operation, to change with every retry rule). nic.ru keeps its exact table, because its
      settling tail is what chooses the grace period. Two readings of `maybe_applied` at nic.ru,
      decided with the lead on 2026-12-08: a zone found without staged changes where the call's own
      edits had been staged is not an undone call (someone else committed or discarded them, so the
      outcome is unknown; `maybe_applied` stays true); and the rollback of what an earlier operation
      left staged counts as a change of this call, so an error after it says `maybe_applied: true`,
      because the flag is defined (`Error::maybe_applied`) as whether the call may have changed the
      provider's state, and that definition already names nic.ru's settling of leftovers as a
      request judged like any other. After the review of 2026-12-08 (not ready: two must-fix
      findings): every wait of a call for another call, the token cache's slot included, is a safe
      point, held to the code by a source scan; a single-record replacement whose delete has started
      completes its create past the grace period (`stop::finishing`), so that the stated invariant
      holds and the bound states the extra requests, rather than documenting a name left without its
      CNAME; nic.ru's `maybe_applied: false` after a rollback of the call's own edits needs a record
      listing that shows the published zone unchanged (one more listing, in place of the one after a
      failed rollback in the bound); a failed `settle_staged` of unknown outcome leaves the mark
      unconfirmed; and the safe-point tests enumerate the explicit points from the code (a probe in
      `stop::point` fires the stop at each in turn, and a list of the points per file fails when one
      is added or removed). After the second review of 2026-12-08: the requests the stop does not
      cut (any settling without a grace period, the single-record replacement past it) wait at the
      client's pacing gate and for its token behind the client's other calls, and the bound says so
      with the term `(c − 1) × I` per attempt for `c` calls of one client at a time and, at a client
      that exchanges a token (nic.ru), up to `c − 1` exchanges of other calls of up to three paced
      attempts each (section 3.7), rather than giving those requests priority: the token exchange
      they may wait for is another call's and queues at the same gate, so priority would have to
      reach the token cache as well, and the crate does not know how many calls an application runs
      through one client. nic.ru boxes its work, and every method of `Stoppable` boxes the client's
      future (decision 108, amended).

138.  **A TXT record that keeps its character-strings is a `RecordData` value of the kept reading;
      the joined value stays the default.** 2026-12-08, the maintainer's decision on open point 6
      (question 1 of the design of items 6, 7 and 13). Section 4.4. A caller who means the strings
      (DNS-SD, RFC 6763 section 6) can write exact strings, read them back, get `Unchanged` on a
      repeat, use `Expect::Matches`, list a zone and wait at the name servers in that reading; a
      caller who does not see no difference, and provider values still equal inspector values
      (decision 9) in the joined reading. The design, by the lead: `CharacterStrings` and
      `TxtBoundaries`; canonical TXT text spells its strings exactly (unchanged for every joined
      value); an `RrSet` states its reading and compares within it (`==` includes it, `same_records`
      does not); the reads take a reading (`get_rrset_with`, `list_rrsets_with`), a write the
      reading of its set; the TXT value operations are unchanged. Rejected: the kept form as the
      only canonical form, which would make a DKIM key built with `Txt` differ from the same key
      stored in other cuts and would change the text of existing values (breaking); separate types
      and operations outside `RecordData`, which duplicate `RrSet`, `Expect` and the outcomes; side
      information beside joined values, which a write would have to compare after all; a per-client
      setting, since the reading is the meaning of a call, not of an account.
139.  **The kept reading is offered only where it was observed live.** 2026-12-08, the maintainer's
      decision (question 2). `Capabilities::txt_boundaries` is `Kept` only for a provider whose
      storing, listing and serving of the strings was seen in a live run (or, for RFC 2136, against
      local BIND, Knot and PowerDNS); a string form not seen is `Error::InvalidInput` after the read
      and before any write. In 0.5.0 it is offered by Selectel v2, Yandex Cloud, Cloudflare, Porkbun
      and nic.ru (observed on their test zones, nic.ru with limits) and by RFC 2136 (from RFC 1035,
      on before the local-server runs, decision 147, and held by them since, decision 149); every
      other client answers `Error::Unsupported` (part `TxtBoundariesKept`) (section 11.2).
140.  **`get_soa` and `update_soa(zone, &SoaFields)` with a per-field capability and a read after
      the write.** 2026-12-08, the maintainer's decision on open point 7 (questions 3 and 4), the
      design by the lead. Section 3.10. Several providers keep the SOA as zone settings, own parts
      of it or take fields on some plans only, so "after the call the SOA is exactly this record"
      cannot be promised: the update names fields, `soa_fields` says which a provider changes and
      `soa_fields_by_plan` which depend on the plan, and the read after the write turns a field the
      provider did not take into `Error::Rejected` with `maybe_applied` true. A named serial follows
      RFC 1982; an equal one is no change. The layer is shared (`src/soa.rs`, a private trait per
      client, the zone name's lock, the safe points of section 3.9). Rejected: `set_rrset` of the
      SOA rrset, which is never `Unchanged` where the provider moves the serial, ignores fields
      silently and has no rrset at the zone-setting providers; an `Expect` argument, since the
      zone-setting providers cannot read a whole SOA record to compare with and a partial update
      that compares the named fields already converges.
141.  **`Capabilities::soa_serial` says who moves the serial.** 2026-12-08. Section 2.5. `Provider`,
      `Application` or `Unknown`; an application that serves secondaries needs to know whether to
      set it. `Unknown` is also the value of a provider whose source the crate has not recorded yet.
142.  **The apex NS rrset is written by `set_rrset` under `Expect::Matches`, where `apex_ns`
      allows.** 2026-12-08, the lead's decision on question 5. Section 3.4. A wrong set can cut the
      zone off, which the crate cannot see (the parent is not the provider's), so the caller must
      state the set it replaces; `Any` and `Absent` are `InvalidInput`, a delete always is.
      `WritableKeepingProviderServers` refuses a set without the servers the provider assigned
      (Azure DNS). Where not writable, `Error::Unsupported` (part `ApexNs`) replaces the
      `InvalidInput` of 0.4: the request is valid, the provider cannot do it (breaking, section
      13.2). Rejected: a dedicated operation, which would mean nothing `set_rrset` does not.
143.  **`Error::Unsupported` names the part of an operation that is not offered: `OperationPart`.**
      2026-12-08, renamed on 2026-12-09 after the review of the core (it was `Feature`, which reads
      as a cargo feature in a crate built around them), with a stable `as_str` like `ErrorKind` and
      `Operation`. Section 2.9. The kept reading, an apex NS write and an SOA field are parts of
      offered operations; one error kind with a field keeps an application's mapping of kinds
      unchanged and lets it tell "not here" from "not this part". Rejected: new error kinds, which
      an application that maps kinds would have to learn for a refusal of the same nature.
144.  **Typed views for SOA and SSHFP.** 2026-12-08, the maintainer's decision on open point 13.
      Section 2.3. The private structs of the parser became public, exhaustive, with `to_data` and
      `from_data`; canonical texts do not change. No length check of the fingerprint and no
      constants for the numbers, as `Tlsa`. Views over canonical text (decision 9), no closed type
      set (decision 4).
145.  **A per-client cap on calls at a time, and the time bound as a public function of the
      settings: `ContextOptions::max_concurrent_calls` and `Provider::time_bound`.** 2026-12-09, the
      maintainer's decision on two linked tasks; amends decision 137 (its "no public calculator" and
      its unbounded term `(c − 1) × I`). Sections 3.7 and 3.9 (rule 13). The bound after a stop
      depended on `c`, the number of calls of one client at a time, which the crate did not bound,
      and an application could not ask what the bound of a call was. Decided: (1) a cap in
      `ContextOptions` (`Option<NonZeroUsize>`), one semaphore per client built from it, taken in
      `Call::observe`, the one admission point every call of every client passes, before the work
      and every lock, held to the work's return, FIFO, released on drop, a safe point of a stop
      (`at::ADMISSION`); a crate-private trait (`admission::Admitted`) makes every client provide
      its admission state and its timing. (2) `Provider::time_bound(operation, grace)` returns a
      `TimeBound` (`after_stop`, `whole_call`, `under_deadline`) of `Bound`s, `Within(Duration)` or
      `Unbounded` with a reason (`NoConcurrencyCap`, `BehindOtherCalls`, `StepsNotCounted`,
      `NotStated`), all `#[non_exhaustive]`, `std::time` only: nic.ru's exact chains, the general
      formula for the others with each client's settling sections counted in requests (section 3.7),
      the worst case throughout (a token exchange inside every request, the longest stated waits,
      every admitted call ahead at the pacing gate and the token cache). A provided method of
      `Provider` with the default `NOT_STATED`, forwarded by `AnyProvider` and `Stoppable`, so that
      an application asks any client without naming the provider; the name is specific enough that a
      collision with a trait an application has in scope is unlikely, and the call can name the
      trait if one occurs. The lead's choices: the default of the cap is `None`, no cap, as in 0.4:
      a finite default would queue the calls of every application that runs more at once through one
      client, whether or not it needs the bound (an ACME application that adds fifty challenge
      values at once would see them serialized behind its pacing and lock waits), and the bound is
      needed only at the clients that pace or exchange tokens and settle, where `time_bound` says
      `NoConcurrencyCap` until a cap is set; the whole call is counted from the admission, since the
      queue in front of it grows with what the application starts. At nic.ru, the context shares its
      name and zone locks between clients, so the per-client cap cannot bound a whole call that
      takes either lock. A nested observed call takes no second place because no public call of a
      client makes one, which a test at a cap of one over every operation of every client holds
      (`tests/stop_admission.rs`, with the stop matrices run at a cap of one). The two-edit cost for
      a nic.ru singleton replacement in section 3.7 assumes one existing record. Repairing several
      records adds a delete for each surplus record, so `set_rrset` gives no finite after-stop
      figure; a deletion without grace has the same limitation. Rejected: a cap per client
      configuration (24 settings, metadata and tests for what one context option does; an
      application that needs different caps builds a second context, at the price of separate name
      locks); a cap per context shared by its clients (unrelated providers would queue behind each
      other); skipping the admission of a nested call by a scoped flag (no client nests, and the
      flag would hide one that started to); starting the event's clock after the admission (the
      event reports the call as the application saw it).

146.  **DS records: a typed view, a refusal at the zone apex, and the inspector asks the parent.**
      2026-12-09, the lead's design for the DS task of 0.5.0. Sections 3.4, 4.10, 7 and 8.13. (1)
      `RecordType::DS` and `Ds` (key tag `u16`, algorithm and digest type `u8`, digest bytes),
      exhaustive like `Sshfp` (RFC 4034 fixes the fields), canonical text
      `<key tag> <algorithm> <digest type> <hex>` with the digest in lower-case hex without spaces,
      as TLSA and SSHFP, so provider values, inspector answers and the generic form of type 43
      compare directly (decision 9). No length check of the digest against its type and no constants
      for the numbers, as decision 144; the algorithm in decimal only, since the mnemonics of RFC
      4034 appendix A.1 are a registry the crate would carry for no provider that uses them. (2) DS
      is writable where `Capabilities::can_write(RecordType::DS)` holds, the way every type is:
      Gcore and Route 53 already list it and RFC 2136 takes any type with a wire form; every other
      client leaves it out (Cloudflare and Porkbun until a probe, decision 147; they write it since
      the probes of 2026-12-09, decision 149). Rejected: a capability of its own (an enum like
      `ApexNs`), which would say what the type set already says, and a flag "DS only next to an NS
      rrset", which no source establishes for most providers. (3) `set_rrset` of DS at the zone apex
      is `InvalidInput`, not `Unsupported`: the request names the child zone for data of the parent,
      a caller's error at every provider, where `Unsupported` means a provider's limit (decision
      142). `get_rrset` and `delete_rrset` there are not refused, so a stray set can be seen and
      removed. The layer does not require an NS rrset at the name, which would need a second read.
      (4) The inspector: `discover_zone_for(question)` returns the zone of the name's parent for DS,
      which is the parent zone at a cut and the name's own zone elsewhere, at the cost of one
      ordinary search; `resolve` uses it per link; a DS question at the apex of the zone a round
      asks is `InvalidInput`, since the child's servers answer "no data" (RFC 4035 section 3.1.4.1)
      and would satisfy an absence the parent contradicts. DS at the root has no parent:
      `InvalidInput`. Rejected: routing such a question to the parent's servers inside
      `observe(zone, …)`, which would ask two server sets in one round. (5) `select_zone` is used
      with the name's parent for DS; no second function. The canonical text of DS values changes
      (section 4.7), part of the incompatible release 0.5.0.

147.  **The lead's rulings on the provider pieces of 0.5.0.** 2026-12-09, after the four provider
      pieces of the design of items 6, 7 and 13 were implemented. Sections 11.2, 11.3, 12.3 and
      12.5. Each settles a point the pieces raised or corrects one: (1) **reg.ru: `update_soa`
      offers MINIMUM only.** The `ttl` of `zone/update_soa` is the TTL of the whole zone (observed
      on 2026-12-08: every record of the zone, and the SOA, was then served with it), so a change of
      it changes more than the SOA; `SoaField::Ttl` is `Error::Unsupported` (part `SoaField(Ttl)`).
      The write sends both times, the TTL unchanged as read, because whether the API takes one alone
      is not documented; `get_soa` still reports MINIMUM and the TTL. The maintainer allowed a live
      test of the SOA times on reg.ru's delegated test zone, restored after the body also when it
      fails (`live_regru_apex`): the one exception to "apex writes only in a throwaway zone that is
      not delegated, or on a local server". Rejected: offering the TTL as well, which lets a call
      that names one field of the SOA change the TTL of every record, and needed a client hook of
      its own in the SOA layer (`SoaBackend::accepts_soa_ttl`, removed again); not offering reg.ru's
      SOA at all, since MINIMUM is documented and the maintainer allowed the test. (2) **Hetzner and
      nic.ru: `get_soa` from the listed SOA record**, by the note under table 3.6 of that design:
      `get_soa` is offered also where the SOA is a listed record without a documented write, since
      reading needs no apex write. Rejected: `Unsupported`, which would hide a record each client
      already reads. (3) **RFC 2136: kept TXT, the SOA, the apex NS and DS at a delegation are on
      before the local-server runs** (`tests/rfc2136_servers.rs`, BIND, Knot DNS and PowerDNS on
      loopback); the lead runs them, and whatever a real server contradicts is then corrected. The
      client reads and writes the RDATA itself, and each behavior is the protocol's (RFC 1035
      section 3.3.14, RFC 2136 sections 3.4.2.2 to 3.4.2.4, RFC 4035 section 3.1.4.1): the runs
      check servers against the protocol, not an undocumented API. This departs from decision 139's
      "observed before offered" for RFC 2136 until the runs. Rejected: switching the extras off
      until the runs, which holds back code with nothing unknown in its source. (4) **Yandex Cloud:
      `soa_serial` is `Application`** (documentation: the service "does not change the SERIAL field
      value"; "increase the value in this field manually"), while `get_soa`, `update_soa` and the
      apex NS write stay off until the probe. Who moves the serial is a documented fact whether or
      not the client writes the SOA. Rejected: `Unknown` until the probe, which decision 141 keeps
      for a provider whose source is not recorded. (5) **DS at Cloudflare and Porkbun is not written
      in this release**; it is added after a probe shows a write accepted and the form it is stored
      in. (4) and (5) were superseded by decision 149 after the probes of 2026-12-09. Rejected:
      adding DS to their type sets now, with the write form not recorded from an observation at
      either. (6) **DNSimple's apex NS write goes through the per-record layer**: the layer reads
      the system NS records and plans creates and deletes, `check_plan` turns the plan into the
      names the set is to hold, and the first request of the plan sends the one `PUT …/ns_records`,
      the others sending nothing. The layer already gives the read, the `Expect::Matches`
      comparison, the name's lock and the outcome. Rejected: a whole-set hook in `src/rrsets.rs` for
      the one per-record provider whose apex set is replaced by one call. (7) **A conformance
      requirement for kept TXT**: a provider whose `txt_boundaries` is `Kept` has a mock test
      `<id>_kept_txt_tells_cuts_apart` that writes `"a" "b"` and `"ab"` through the shared helper
      `tests/common/kept.rs` and reads them back as two distinct records; the source check of a kept
      reader accepts `RecordData::from_provider_kept`, `CharacterStrings::decode` or a direct
      `CharacterStrings::new`. Two records that differ only in their cuts are what a joined
      comparison anywhere in a client would merge, and one shared helper holds every kept client to
      the same case. Rejected: the source check for `from_provider_kept` alone, which Porkbun
      (strings built directly) and RFC 2136 (wire RDATA) do not use.

148.  **`zonewright-mock` keeps `axum` and `serde_json` types in its public signatures and
      re-exports both crates.** 2026-12-09, the lead's choice in the public-API review of 0.5.0.
      Sections 12.1 and 13.2. The mock is built on `axum` (decision 8): `MockServer::start` and
      `start_on` take the `axum::Router` a consumer's own mock is written in, the renderers of
      `echo` return an `axum::response::Response`, `LoggedRequest` holds the request's `Method`,
      `HeaderMap` and body `Bytes` as `axum` re-exports them from `http` and `bytes`, `Fault` takes
      bodies as `impl Into<Bytes>`, and `echo::Echoed` holds a `StatusCode` and a `Method`. Data
      structs and helpers of the HTTP mocks carry JSON as `serde_json::Value` and
      `serde_json::Map<String, Value>`, the form the provider's API has. The mock re-exports `axum`
      and `serde_json` (feature `http`), so a test names these types through the mock and gets the
      versions it is built with. Moving to an incompatible version of either crate is a breaking
      change of the mock and, with the shared version, a minor release of both crates (section
      13.2). `zonewright` is not affected: no third-party type but `secrecy::SecretString` and the
      `serde` traits appears in its public signatures. Rejected: wrapping these types in the mock's
      own (methods and headers as strings, bodies as `Vec<u8>`, JSON as text), which would break
      every consumer test that reads the request log, take from a consumer's mock the router it is
      written in, and still tie the mock to `axum` inside; a private copy of the JSON model, which
      would duplicate `serde_json` for no gain to a test.

149.  **The lead's rulings on the probes of 2026-12-09 and the review of the provider pieces.**
      2026-12-09. Sections 3.10, 11.2, 11.3 and 13.4 (items 45 to 47, 54 to 60). It supersedes
      decision 147 (4) and (5) (Yandex Cloud's SOA and apex NS stay off, DS stays off at Cloudflare
      and Porkbun), which the probes answered, and takes RFC 2136 out of the exception of 147 (3):
      the runs against local BIND, Knot DNS and PowerDNS hold every kept form the client offers, so
      decision 139 is met there as it is elsewhere. (1) **Two SOA fields one member sets are written
      only together.** At Gcore (`nx_ttl`) and DigitalOcean (the SOA record's `ttl`) one member of
      the API sets MINIMUM and the TTL of the SOA rrset at once (observed); `soa_fields` lists both,
      and an update names both with one value or neither, else `InvalidInput` before any request.
      This keeps `update_soa`'s contract, "changes the fields `update` names, and nothing else": a
      field named alone would change the other unnamed. The rustdoc of `Capabilities::soa_fields`
      and `Provider::update_soa` states that such pairs exist. At DigitalOcean the same member sets
      the zone file's `$TTL`, which no record the API lists follows (each carries its own TTL); the
      client's rustdoc and `PROVIDERS.md` say so. Rejected: offering neither, which leaves fields
      the API writes unreachable through the crate; offering one alone, which breaks the contract; a
      capability for pairs, which would change the public `Capabilities` for two providers (a later
      minor release can add one). (2) **RFC 2136: the SOA update is never sent without its
      prerequisite.** PowerDNS 4.9.20 fails the value prerequisite on an SOA an UPDATE replaced,
      until another change advances the serial. First tried (5c9a2e4): on NXRRSET the client read
      the SOA again and, when it was unchanged, sent the update once more without the prerequisite,
      only with the serial as read plus one, on the argument that another writer's SOA taken in that
      round trip carries a greater serial, so the resend would be ignored (RFC 2136 section
      3.4.2.2). Withdrawn after the second review of 0.5.0: the argument holds only where the server
      serves the SOA it stores and every other writer goes through UPDATE. PowerDNS 4.9.20 with the
      zone metadata `SOA-EDIT` (`INCEPTION-INCREMENT` and `INCEPTION-EPOCH`, signed and unsigned)
      serves another serial than it stores while the stored one is below the form `SOA-EDIT`
      computes (the zone as loaded, serial 1), and then fails the prerequisite on the served SOA;
      there another writer's SOA with the stored serial plus one was taken in the window, and the
      resend with the served serial plus one, without the prerequisite, overwrote it (observed on
      2026-12-09 with the client's sequence sent by `nsupdate`, repeated by `pdns_soa_edit` in
      `tests/rfc2136_servers.rs`). A writer outside UPDATE (an HTTP API, a zone reload) can store an
      SOA with the same or a lower serial at any server, which the resend would overwrite too. Hard
      rule 2 allows a guarantee within one process only where the API offers no conditional write,
      and RFC 2136 has one. Decided: when the second read finds the SOA unchanged, the answer is
      `Error::Conflict`, nothing written, with a hint that names the likely causes (a server that
      serves another SOA than it stores, such as PowerDNS with `SOA-EDIT` or BIND with inline
      signing; a server that does not match a prerequisite on an SOA an UPDATE wrote, such as
      PowerDNS until another record changes). At PowerDNS with its default settings an `update_soa`
      right after another one is therefore `Conflict` until a record of the zone changes; the
      capability is per client, so this is documented, not probed. Rejected: the resend with the
      serial as read plus one (above); resending only when the SOA read is the one this client last
      wrote, which still overwrites an SOA a writer outside UPDATE stores with the same serial in
      the window; a probe of the server's behavior, which would make a capability depend on a server
      setting the client cannot read. (3) **DigitalOcean's `get_soa` reports no serial**: the zone
      file's serial moves, while the name servers serve 0; a reported serial that no server serves
      would mislead a caller that compares it with the inspector. `soa_serial` is `Provider` (the
      zone file's serial). (4) **Gcore reads RNAME only in the one form seen served** (`contact` of
      the form `<label>@<domain>`), and offers neither MNAME nor RNAME (refused by the Free plan,
      the only plan observed); the serial is not offered (replaced by the Unix time). (5)
      **Cloudflare offers no `get_soa`**: the zone settings report no serial and a `ttl` that is not
      the served one. (6) **DS without an NS rrset**: Porkbun's client refuses the create itself,
      since its read sees every record at the name and the API's refusal names no reason;
      Cloudflare's client returns the API's code 9210 as `InvalidInput`, since its read covers only
      the name and type written. Gcore writes it as before (taken and served without NS). (7) **Kept
      TXT forms with an empty string are the forms seen, nothing wider.** First decided
      (2026-12-09): generalized per position, so that Yandex Cloud wrote an empty string with a
      non-empty one on both sides and Selectel v2 one followed by a non-empty one,
      `"a" "" "b" "" "c"` included though only `"a" "" "b"` was tried; Cloudflare and Porkbun wrote
      any record whose first and last strings are not empty, on the same reading. Narrowed after the
      second review of 0.5.0 (S2) to the letter of decision 139, "a string form not seen is
      `Error::InvalidInput`": a form is the number of strings and which of them are empty. Yandex
      Cloud, Cloudflare and Porkbun write, besides strings that are not empty, only `"a" "" "b"`
      (three strings, the middle one empty); Selectel v2 only that and `"" "x"` (two strings, the
      first empty). Every other form with an empty string beside others is refused after the read
      and before any write, and each of the four reads a listed record of such a form as
      non-canonical data, as listed, since how its name servers serve it was not seen: Selectel v2
      since the second review, Yandex Cloud, Cloudflare and Porkbun since the third (S3), whose
      readers had taken any empty string between two others (Yandex Cloud's also one first or last)
      as one string. A wider reading (an empty string anywhere between two non-empty strings, or
      first before any number of them) waits for the maintainer's approval or for a probe that sees
      it. (8) **nic.ru's kept forms are the forms seen served as listed.** First decided
      (2026-12-09): any record whose text (the strings joined by `" "`, a quote or backslash counted
      twice) is at most 254 octets, by the rule derived from the probes, though records of 20 to 254
      octets with several strings were not tried. Narrowed after the second review of 0.5.0 (S2):
      one string of at most 254 octets of record text (the limit the client had for one string; a
      255-octet string alone was never seen served), and two strings of at most 19 octets of record
      text (`part one`, `part two`, 2026-12-07, the longest record of several strings seen served as
      listed). Two strings of 20 to 254 octets and three strings or more are refused before any
      write and read as non-canonical data. Their opaque representation preserves each listed
      element so distinct boundaries remain distinct in a stored expectation; the live step of item
      12 writes the two forms offered. A wider reading (up to the 254 octets the rule predicts, or
      more than two strings) waits for the maintainer's approval or for a probe of plain requests
      that sees it. The joined writer is not changed: the rule derived from the probes predicts that
      a value cut below 255 octets (a cut moved back for a space or a character of several octets)
      can be served with a space added, which no joined write has shown (item 60); a live run
      decides before the client of a verified provider changes. (9) **reg.ru's MINIMUM is not
      restricted to the values seen applied** (`1h`, `2h`, `3h`): which values the API drops is not
      established, and the read after the write reports a drop as `Rejected` with `maybe_applied`
      true. (10) **Route 53 reads the SOA and writes neither it nor the apex NS rrset** until a live
      run shows which request the service takes (the review of 0.5.0, M3; item 48). (11)
      **Observations of the probes go to a provider's notes**, never into the "Verified" column of
      `PROVIDERS.md`, which records the maintainer's final series.

150.  **Readiness is an opt-in sampled stability check.** Section 8.16. One policy combines
      authoritative agreement with a fixed selection of recursive resolvers and one stability
      window; a failed round resets it. This avoids treating one successful sample as sustained
      agreement without claiming continuous visibility. The provider recommendation is separate from
      the propagation timeout, and zero/zero preserves the legacy wait.

Section 13.4, the open points, is in [`13-open-points.md`](./13-open-points.md).
