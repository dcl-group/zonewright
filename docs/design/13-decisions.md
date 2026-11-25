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
  `Operation`, `NameError`, `RecordError`, `RrsetTtl`, `FieldKind`, `TypeSet`, `Preconditions`,
  `TtlSupport`, `ProviderDefaultTtl`, `ValueGuarantee`, `SkipReason`, `Expect`, `SetOutcome`,
  `DeleteOutcome`, `AddOutcome`, `RemoveOutcome`, `SvcParam`, `AnyProvider`, `CnameError`, and in
  the inspector `Answer` and its variant `Records`, `Condition`, `NsDiscovery`, `IpFamilies`,
  `NotAsked`, `AddressRefusal`, `InspectorError` and each of its variants.
- `#[non_exhaustive]` structs: `ProviderMeta`, `ConfigField`, `Capabilities`, `CheckReport`,
  `ZoneCheck`, `ZoneInfo`, `ZoneListing`, `SkippedRrset`, `ContextOptions`, `HttpProxy`, every
  `…Config` and `…Credentials`, `yandex_cloud::AuthorizedKey`, `CnameChain`, `InspectorConfig`,
  `NameServer`, `WaitOptions`, `ServerReport`, `Report`, `Question`, `Expectation`.
- Exhaustive on purpose: `Mx`, `Srv`, `Caa`, `Tlsa`, `Svcb`.
- The `#[non_exhaustive]` structs that an implementation of `Provider` has to return (`CheckReport`,
  `ZoneCheck`, `ZoneInfo`, `ZoneListing`, `SkippedRrset`) have `new` constructors taking today's
  fields. A field added later gets a default in `new` and a setter, so existing callers keep
  compiling.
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
- Third-party types in public signatures: `secrecy::SecretString` (credentials), and the `serde`
  traits as implemented for public types. Nothing from `reqwest`, `rustls`, `hickory`, `jiff`,
  `serde_json`, `tokio` or `bytes`.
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
    Section 4.4. Rejected: keeping boundaries, which no two providers preserve alike.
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
26. **No overall deadline per operation; every part is bounded and the future can be dropped.**
    Section 3.7.
27. **A stale zone identifier is re-resolved once before "not found" is believed.** Section 3.8.
28. **Unsupported operations are default trait methods returning a typed error; the trait is not
    sealed.** Section 2.6.
29. **Capabilities and metadata are static per provider and present in every build.** An application
    can describe a provider it did not compile in.
30. **SOA and the apex NS set are not writable in this version.** A guard rail, lifted when a
    consumer needs it.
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
    static list, no iterative descent.** Section 8.1.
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
    Timeweb Cloud can request it only for new records; a bool would either overstate it or hide it.
    The `ttl` setting's spelling is `"provider_default"`, not `null` (section 2.8).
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
      which needs `unsafe` or a new dependency.

Section 13.4, the open points, is in [`13-open-points.md`](./13-open-points.md).
