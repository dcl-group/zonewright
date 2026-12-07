# zonewright design: Testing

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 12. Testing

### 12.1 Mocks

The default test run needs no network and no real credentials. Every client is tested against a
stateful mock of its provider's API in the workspace member `zonewright-mock`: an HTTP server on
`127.0.0.1` with an ephemeral port (for RFC 2136, a DNS server on TCP and UDP, the client using
TCP), holding zones and records in memory and behaving as the provider's documentation describes.
`zonewright-mock` is a published crate, released with `zonewright` under the same version number, so
that the tests can be built from the published package and applications can test their own use of
`zonewright` without live accounts. Stateful mocks rather than a request-matching library, because
the properties under test are about state: a foreign value is still there afterwards, a second
identical call writes nothing, a write is rejected when the set changed in between.

Every mock offers the same control surface: a seed, the list of requests received (method, path,
query, all headers, body and the status answered; for RFC 2136, the list of messages), direct access
to the stored records, and fault injection (answer the next N matching requests with a status, a
`Retry-After`, a redirect, an oversized or truncated body, slow headers, a delay, or a dropped
connection; insert a foreign change before the next write; recreate a zone under a new identifier).
A panic of a mock's own code while it serves a request is caught and answered, because a connection
closed without an answer is what the injected fault produces, and a broken mock could make a test of
a lost reply or of any transient failure pass (decision 94 of section 13.3). What is covered, server
by server:

- The HTTP harness under every provider mock except RFC 2136, and under the echo server, catches a
  panic of a route handler and of the hook or the predicate of a fault, answers `500` with a body
  that says so and records the status in the request list.
- The RFC 2136 mock, which is a DNS server and does not use that harness, catches a panic of its
  request handler and answers SERVFAIL (RCODE 2) with the request's ID, opcode and question. The
  answer is signed with TSIG when the request names a key the mock knows, so that the client can
  verify it and sees the RCODE rather than an answer it cannot trust; the request's own MAC is not
  checked again, since that check may be what panicked. The list of messages shows the request with
  that RCODE. A request that cannot be read again after the panic, or whose answer cannot be built,
  gets no answer: the connection is closed.
- The DNS server of the inspector tests catches a panic of the code that decides the answer to a
  query and answers SERVFAIL with the query's ID and, when the query can be read, its question. Its
  log holds queries and no answers, so the panic shows in the answer and in the test output only.
- The forward proxy and the SOCKS5 proxy catch nothing: a panic ends the task of the connection,
  which closes it. Neither runs code a test supplies, and once a proxy relays it has no message of
  its own to answer with.

In the two DNS servers the catch is around the handling of a request; the lines that write an answer
to the socket run outside it. SERVFAIL is also what a test can inject on purpose (`Fault::rcode`,
`Action::Rcode`): unlike the `500` of the HTTP harness, whose body names the cause, the answer alone
does not tell the two apart, and the panic message in the test output does. Nothing is caught in a
build with `panic = "abort"`.

Mocks that issue tokens can revoke them and count how many they issued. The Route 53 mock verifies
the SigV4 signature, the RFC 2136 mock verifies and produces TSIG, and the Yandex Cloud mock
verifies the PS256 signature, each with code that shares nothing with the crate under test.

Every provider mock also reports each change of the records it would publish as one type: the
complete rrset of a name and type after the change, in zone-file text, whatever the shape of the
provider's API. A mock computes its published state in one function, and the difference before and
after each change is emitted under the mock's lock, so subscribers see changes in order. A link
applies these changes to the mock DNS server, so that a test of an application that issues
certificates over DNS-01 can serve the provider's records to its ACME server: `settled` replaces
sleeping, and a hold or a delay models propagation. Mocks listen on loopback by default and on a
given address with `start_on`, for a stand whose parts run in different containers. What is stable
in the mock's API within a minor version is stated in its crate documentation.

The crate also holds the echo server of the secret tests (section 12.2), a forward proxy (`CONNECT`
and plain forwarding, optional Basic authentication) and a SOCKS5 proxy (optional username and
password) for the transport's proxy tests, and a loopback DNS server over UDP and TCP, either
authoritative or recursive, for the inspector tests.

Every server of the crate stops when its handle is dropped. The DNS server, the RFC 2136 mock and
the two proxies run each connection, and the DNS server each UDP answer, as a task in a set that the
accept loop owns, and both directions of a relayed connection in one task; the set ends its tasks
when the loop ends, so the drop closes every open connection and nothing of the server runs on until
a client closes its side (decision 95 of section 13.3). The HTTP server under the provider mocks
stops accepting and closes each connection once its current request is done.

The mock crate has cargo features of its own, so that a test build of an application compiles the
mocks it uses and not all twenty-four with their dependencies (decision 96 of section 13.3):

| Feature               | Enables                                                                        | Optional dependencies it turns on          |
| --------------------- | ------------------------------------------------------------------------------ | ------------------------------------------ |
| one per provider mock | the module of that provider ID; every one except `rfc2136` enables `http`      | see the `[features]` table of the manifest |
| `http`                | `MockServer`, `RequestLog`, `Fault`, `Faults`, the re-export of `axum`, `echo` | `axum`, `serde_json`                       |
| `dns`                 | `dns::DnsMock` and `link`                                                      | `hickory-proto`                            |
| `proxy`               | `proxy::ProxyServer` and `socks::SocksServer`                                  | `base64`                                   |
| `all`                 | every feature above                                                            | their union                                |

`all` is the default feature, the opposite of the crate itself (decision 6): the mock crate is a
dev-dependency, where compiling too much costs build time and nothing else, and a
`[dev-dependencies]` entry written before the features existed keeps getting every mock. A provider
mock's feature has the name of the provider's feature in `zonewright`, so one word names the client,
its mock, both modules and the test file. The shared modules are compiled as far as their own
dependencies allow: `changes` always (it needs `tokio` only), the request log, the fault queue, the
connection type and the echo server with `http`, the link with `dns`, and the common core of the
Gcore and EdgeCenter mocks with either of the two. Among the optional dependencies, `aws-lc-rs` is
turned on by `google_cloud`, `ovh`, `rfc2136`, `route53` and `yandex_cloud`, `roxmltree` by `nicru`
and `route53`, `base64` by `google_cloud`, `nicru`, `yandex_cloud` and `proxy`, and `serde` by
`acme_dns`, `selectel_v2` and `vk_cloud`. `zonewright` itself takes the mock crate with its default
features, whatever features its own tests are built with: its test files are gated on the client's
feature, and a second list of mock features per test target would have to be kept in step with it by
hand.

Fixtures are synthetic. Keys are generated inside the tests.

### 12.2 Secret tests

For every client, in its own test file:

- `<id>_secret_echo`. The echo server answers every request with the chosen status and a body that
  repeats the request's body and its authentication headers inside the fields a client reads error
  text from (JSON or XML as the client expects); token endpoints hand out a canary token and the
  server then echoes that too. The credentials are canaries containing `@`, a space, `/`, `+`, both
  quotes, `& < > \ ~ * =`, non-ASCII letters (in the password canary) and (where a header does not
  carry them) a newline, so that every encoding and escaping changes them. The test runs for every
  dialect of the shared support in `tests/common/echo.rs`: each renderer of the echo server (JSON as
  `serde_json`, PHP, Go and .NET escape it, with `\uXXXX` and a plain `/`, PHP JSON after a notice
  line, JSON inside JSON, JSON under a key no client reads, form-encoded JSON, XML with named
  entities, numeric references or minimal escaping, plain text) with the text verbatim, and each
  spelling (form-encoding with `+`, `%20` or lowercase hex; the percent-encodings of Python,
  JavaScript, RFC 3986 and Go) inside JSON and plain text. It runs `check` and a write, requires the
  write to fail, and asserts on the `Display` and `Debug` of every error, on every
  `ZoneCheck::detail`, and on the client's `Debug`: no canary in any of those spellings, no fragment
  of one, no JWT; and the write's error does contain `[redacted]`, which proves the echo reached the
  error path and the test is not vacuous. It also asserts that the API endpoint, and for token
  clients the token endpoint, were actually reached. Every secret field of the credentials is
  covered.
- RFC 2136 has no HTTP echo. Its equivalent, `rfc2136_secret_not_in_errors`, asserts that the TSIG
  secret, in base64 and in hex, does not occur in any error or `Debug` output across the error paths
  of its mock.
- `<id>_refusal_carries_the_provider_code` and `<id>_provider_code_never_carries_a_credential`, for
  every client that reads a provider code from an answer: a refusal carries the code of the
  documented error body, and a code that repeats a credential is not carried and leaves no trace of
  it in the error. RFC 2136 builds its codes from its own table of RCODE mnemonics, so nothing the
  server sends enters them; its file tests them under other names.
- `<id>_no_secret_in_logs`. A `tracing` subscriber at `TRACE` captures everything while the client
  goes through a success, a 401 and a 500; the capture must contain the transport's event and none
  of the canaries or issued tokens.

In every provider's test file, a compile-time check that its client type and its credentials type
implement neither `Display` nor `Serialize`.

Once for the crate: unit tests of the scrubber (every spelling, every decoded dialect, the truncated
tail, an encoding that outruns the decoded part, a long text read only at its beginning with the
result of the whole, run-time tokens per slot, registration during a scrub and from several threads,
its `Debug`); the transport's secret tests over every dialect and every credential position (bearer,
custom header, form body, JSON body, query), which also require the message to be kept, with the
canaries cut out in place, wherever the echo uses a spelling the scrubber knows exactly; a test that
a redirect is not followed and that the address it points to receives no connection, with and
without a client certificate (`src/http/tests.rs`); a source scan for `bearer_auth` and `basic_auth`
(`tests/transport.rs`).

### 12.3 Invariant tests

For every client, in its own test file, where the operation exists:

- `<id>_name_outside_zone_sends_nothing`: for a name in another zone, a name that merely ends with
  the zone's text, and a sibling zone, every mutating operation returns `NameOutsideZone` and the
  mock's request log is empty, token requests included.
- `<id>_add_is_idempotent`: `Created`, then `Appended` for a second value, then `AlreadyPresent`,
  with no write request for the last.
- `<id>_never_removes_foreign_value`: removing an absent value next to a foreign one writes nothing
  and returns `NotPresent`; adding and removing our value leaves the foreign value, its TTL and its
  attributes as they were.
- `<id>_remove_last_value_deletes_rrset` and `<id>_remove_is_idempotent`.
- `<id>_concurrent_adds_are_serialized`: two adds to one name from two clients sharing a `Context`
  both end up in the rrset, with the mock delaying the first write.
- For conditional-write providers, `<id>_concurrent_change_is_conflict`: a foreign change inserted
  between the read and the write is not lost.
- For providers with record-level operations, `<id>_failed_expectation_is_precondition_failed`:
  `Expect::Absent` on an existing set and `Expect::Matches` on a changed one return
  `PreconditionFailed` and write nothing; and, for those that can list rrsets,
  `<id>_listing_reports_skipped_sets`.
- `<id>_stale_zone_id`, for every client that caches zone identifiers: after the mock recreates the
  zone under a new identifier, the next operation succeeds or fails cleanly and the one after it
  succeeds; a removal never reports `NotPresent` for a value that is there.
- `<id>_writes_are_sent_once`, for every client that writes: with a `502`, a `429` and a `401`
  injected on each write request, the request log holds exactly one such request per operation.
- `<id>_unsupported_operations_send_nothing`, for every client with an unsupported operation.
- For Route 53, which signals throttling with HTTP 400 (`Throttling` or `PriorRequestNotComplete`):
  `route53_throttled_read_is_retried`, `route53_throttled_look_is_followed_by_another` (a throttled
  status request of a change is followed by the next one) and `route53_throttled_write_is_sent_once`
  (a throttled change batch is sent once and returns `RateLimited`).

`tests/conformance.rs` holds the checks that span providers: `parse(as_str(id)) == id` for all IDs,
serde round trip, the literal table of section 2.4, the comparison with `PROVIDERS.md`, the metadata
fields equal to the keys of the corresponding types (the non-secret keys equal the keys of the
`Config` type, read by serializing it; the secret keys equal the fields of the `Credentials` type,
read from its definition; and, through `AnyProvider::from_json` from the sample configuration with
one key changed at a time, a required key is required, an optional default is accepted, a secret key
and an unknown key are refused in the settings), the error for a settings object without a required
key naming that key for every such key of the metadata, a JSON array refused as settings, as
credentials and as a JSON text inside the credentials of acme-dns, Yandex Cloud and Google Cloud DNS
(section 2.8), an unsupported operation returning `Unsupported` with zero requests (every endpoint
of the sample configuration points at a loopback TCP listener and UDP socket that must see nothing),
every default endpoint being `https`, the cross-field constraints of the metadata being the ones the
clients enforce (each client built with every combination of a constraint's keys), every
`FieldKind::Json` field accepting its document as a string, the bounds of every integer field lying
within ±(2^53 − 1), a scan that no file under `src/providers/` calls `Detail::new` or a text-taking
`Error` constructor, and a scan that every provider's test file defines the required test names of
sections 12.2 and 12.3, derived from the provider's capabilities (and, for `stale_zone_id`, from
whether its sources use the zone-ID cache; for the two provider-code tests,
`refusal_carries_the_provider_code` and `provider_code_never_carries_a_credential`, from whether its
sources make a provider code), with these explicit exceptions: `rfc2136` has its own secret test,
`rfc2136_secret_not_in_errors`, instead of `secret_echo`, and is not held to the provider-code tests
(its codes come from its own table of RCODE mnemonics, never from the server's text), and Route 53
has the three throttling tests above. The same scan requires the compile-time check of section 12.2
in every provider's test file, for the client type and its credentials type. It reports every
missing name of every provider at once. The scan is what keeps "tests cover this for every client"
true when a provider is added. Two more checks hold the cargo features to section 9.1: the
`[features]` table of the manifest, read as text, enables for every provider the private layer
features that its capabilities and its sources call for, and no `cfg` condition outside a provider's
own directory names more than eight provider features.

Four of these checks compare the crate with files of the repository: the comparisons with
`PROVIDERS.md` (identifiers, names, verified flags) and the one that the license texts in the crate
directories, `zonewright` and `zonewright-mock`, equal those at the repository root. A published
package does not contain those files, so `packaged()` (the package carries `.cargo_vcs_info.json`)
makes the four return early when the tests run from the package; the other checks run there as well.

The generic value layer is additionally tested against an in-memory backend for all three native
shapes, including duplicates of a value, non-plain values and failures injected between the read and
the write.

Section 12.4, on carrying over the tests of the earlier implementations, is in
[`history.md`](./history.md).

### 12.5 Live tests

Live tests are `#[ignore]` and are run only by the maintainer. The procedure by which a client is
tested and judged verified is in [`TESTING_PROVIDERS.md`](../../TESTING_PROVIDERS.md). Most live in
the provider's test file under `tests/`; two live inside the crate (below). Their names come in two
forms, `live_<id>_<what>` (`live_hetzner_add_and_remove`) and `<id>_live_<what>`
(`ovh_live_assumptions`); both exist, and nothing, neither the conformance scan of section 12.3 nor
a filter in any script, depends on the form. The tests of Gcore and EdgeCenter are written once in
`tests/common/gcore_shared.rs` and take their environment prefix from the provider, except four of
Gcore's live tests: since 2026-12-07 `live_gcore_read_only`, `live_gcore_record_round_trip`,
`live_gcore_probes` and `live_gcore_assumptions` are in `tests/gcore.rs`, in the form
`TESTING_PROVIDERS.md` sets (the name servers asked after every write and removal, every writable
type in the assumptions test), while EdgeCenter keeps the shared ones until its own run.

Every live test reads:

- `ZONEWRIGHT_LIVE_<ID>_SETTINGS`: the settings JSON;
- `ZONEWRIGHT_LIVE_<ID>_CREDENTIALS`: the credentials JSON;
- `ZONEWRIGHT_LIVE_<ID>_ZONE`: a zone the test may write to;

with `<ID>` the provider ID in upper case (`ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE`). The assumptions
tests, the probes and the two tests inside the crate also read `ZONEWRIGHT_LIVE_<ID>_PREFIX`: the
label prefix under which they create their names (`<prefix>-<random>`). The deSEC assumptions test
reads two more, both optional and skipped when unset: `ZONEWRIGHT_LIVE_DESEC_SCOPED_CREDENTIALS`,
the credentials JSON of a second token whose policies restrict writes, and
`ZONEWRIGHT_LIVE_DESEC_SCOPED_NAME`, the name that token's policy allows. A missing required
variable fails the test with a message naming it. The inspector has no live test.

Four kinds of live test come first; the read-only test, the probes, the paging test and the rate
probe are described after the table below:

- **Add and remove**, `live_<id>_add_and_remove` (`live_acme_dns_add` for acme-dns): adds values
  under a generated label with the value operations and removes exactly those.
- **Record round trip**, `live_<id>_record_round_trip`: create, read, replace, unchanged repeat,
  list and delete of an rrset of a generated name. The TXT value tests of Cloud.ru and reg.ru also
  carry a record-level part, and those of Selectel v2 and Cloud.ru a probe of two concurrent
  creates.
- **Assumptions**, `<id>_live_assumptions` (`live_<id>_assumptions` for Gcore and EdgeCenter), for
  the newer clients: it exercises what the provider's documentation leaves open and the client's
  code marks as an assumption (answer forms of names and TXT values, bounds of the TTL, the apex,
  filters, paging, the answer to a create that meets a concurrent one), reads each result back and
  states in its documentation what it does not cover.
- **Conditions of a write**, in the crate rather than in `tests/` because they call the client's
  low-level operations, which the public API never lets a caller use with a wrong condition:
  `src/providers/google_cloud/live.rs` (`live_google_cloud_change_semantics`) sends changes whose
  deletion differs from the stored rrset, that add an existing rrset, or that combine a valid
  addition with a deletion matching nothing, and shows that the service refuses each and applies
  nothing; `src/providers/azure_dns/live.rs` (`azure_dns_live_conditions_are_enforced`) shows that
  the service enforces the `If-Match` and `If-None-Match` conditions every write of the client
  carries, including a stale ETag, which no public operation can produce since each reads first.

The tests of Gcore and EdgeCenter were extended on 2026-12-05, before their first live run, and
those of Timeweb Cloud, Yandex Cloud, Yandex 360, nic.ru, reg.ru and Beget on 2026-12-06. Each of
the ten verified providers (Selectel v2, Gcore, Yandex Cloud, Yandex 360, nic.ru, reg.ru, Timeweb
Cloud, Porkbun, Cloudflare, DigitalOcean) has the five tests of the standard procedure,
`live_<id>_read_only`, `live_<id>_add_and_remove`, `live_<id>_record_round_trip`, `live_<id>_probes`
and `live_<id>_assumptions`; Gcore also has `live_gcore_paging` and `live_gcore_rate_probe`. The
tests of the other providers are not yet brought to it. The helpers are in `tests/common/live.rs`,
where the read-only test and the probes are written once for any provider:

- A live test prints the names it is about to write before it writes, and after its cleanup either
  that everything was removed or each entry that was not: the lines by which a person finds what a
  failed or killed run left in the zone.
- The crate's `tracing` events from `DEBUG` up go to standard error (method, path and status of
  every request), and the transport's events are also collected, so that a test can print or assert
  the statuses of a step. Events of the HTTP stack below the crate are left out.
- With the `inspector` feature, the add-and-remove and round-trip tests ask every authoritative name
  server of the zone after each write and wait until all serve exactly what was written, and after
  the removal until none does; a timeout fails the test with each server's last answer. The wait is
  the provider's default propagation timeout, or `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS`.
  `ZONEWRIGHT_LIVE_DNS=off` skips the step, for a zone that is not delegated to the provider;
  without the feature it is skipped too, and either skip is printed.
- **Read only**, `live_<id>_read_only`: the connection check, the zone listing and the record
  listing of the zone. It writes nothing, and is the first test to run against a new account.
- **Probes**, `live_<id>_probes`: the check and a read of a zone the account does not hold, with the
  statuses printed; an AAAA and an NS set written and read back; a create with the smallest and with
  the largest TTL the client accepts, where a refusal is an observation and not a failure. A client
  without record-level writes (Beget) runs the first part alone.
- **Paging**, `live_gcore_paging`, for Gcore alone: creates 120 A sets
  (`ZONEWRIGHT_LIVE_PAGING_SETS` overrides the number), lists the zone, asserts that each set is in
  the listing once and prints the number of listing requests.
- **Rate probe**, `live_gcore_rate_probe`, for Gcore alone: up to 100 reads of an absent name in a
  row, stopped at the first refusal; it prints the count, the time and the statuses, and writes
  nothing.

Which client has which of the four kinds above:

| Provider        | Add and remove | Round trip | Assumptions | Conditions of a write |
| --------------- | :------------: | :--------: | :---------: | :-------------------: |
| `acme_dns`      |      yes       |     -      |      -      |           -           |
| `azure_dns`     |       -        |     -      |     yes     |          yes          |
| `beget`         |      yes       |     -      |      -      |           -           |
| `cloud_ru`      |      yes       |    yes     |      -      |           -           |
| `cloudflare`    |      yes       |    yes     |     yes     |           -           |
| `desec`         |      yes       |    yes     |     yes     |           -           |
| `digitalocean`  |      yes       |    yes     |     yes     |           -           |
| `dnsimple`      |      yes       |     -      |     yes     |           -           |
| `edgecenter`    |      yes       |    yes     |     yes     |           -           |
| `gandi`         |      yes       |    yes     |     yes     |           -           |
| `gcore`         |      yes       |    yes     |     yes     |           -           |
| `google_cloud`  |      yes       |    yes     |     yes     |          yes          |
| `hetzner`       |      yes       |    yes     |      -      |           -           |
| `nicru`         |      yes       |    yes     |     yes     |           -           |
| `ovh`           |      yes       |     -      |     yes     |           -           |
| `porkbun`       |      yes       |    yes     |     yes     |           -           |
| `regru`         |      yes       |    yes     |     yes     |           -           |
| `rfc2136`       |      yes       |    yes     |      -      |           -           |
| `route53`       |      yes       |    yes     |      -      |           -           |
| `selectel_v2`   |      yes       |    yes     |     yes     |           -           |
| `timeweb_cloud` |      yes       |    yes     |     yes     |           -           |
| `vk_cloud`      |      yes       |    yes     |      -      |           -           |
| `yandex_360`    |      yes       |    yes     |     yes     |           -           |
| `yandex_cloud`  |      yes       |    yes     |     yes     |           -           |

The rules that hold for all of them. A live test works only under names it generates
(`_zw-live-<random>` or `zw-live-<random>` below the zone, or `<prefix>-<random>`). It runs its body
as a separate task and afterwards, whether the body returned or panicked, cleans up: it removes
exactly the values it added, with the value operations, and deletes only the rrsets of its own
generated names, by name and type; what the cleanup could not remove is listed in the failure.
Nothing is listed and deleted by pattern, and a test touches no record it did not create. acme-dns
is the exception: it writes at the registration's own name and has no delete, so its test needs a
registration set aside for testing.

Two clients need care with the zone. For OVHcloud every write refreshes the zone, which publishes
whatever else is staged in it, so the zone given to the tests should have nothing staged. The deSEC
tests pace themselves under the provider's rate limits (a write every 4.1 seconds, a throttled
operation waited out, each cleanup with a budget of its own), so the assumptions test takes minutes
and the three tests together stay under the limit of 100 writes per hour per domain only when run
once an hour.

Seven questions wait for an observation of the live API: on 2026-11-24 the maintainer decided that
the code stays as it is until each has been answered (there were eleven; the one about Gcore's rate
of requests was answered on 2026-12-05, item 31 of section 13.4, and on 2026-12-06 the ones about
Timeweb Cloud's listings, item 18, and Selectel v2's long and equal TXT contents, item 44, as well
as the Yandex Cloud parts of items 40 and 41, and reg.ru's removal matching, item 43). Section 13.4
has every one in full, with the observation that answers it and the code the answer would change;
this is the list of what a live run should establish beyond what the tests above assert. The tests
do not ask these yet, and what items 37, 39 and 41 ask cannot be observed through the public API (a
request no operation sends, or the body of an answer the client reads by its status), so they need a
test inside the crate, like the two of the fourth kind above.

| Question for the live API                                                                     | Provider                                      | Item of 13.4 |
| --------------------------------------------------------------------------------------------- | --------------------------------------------- | :----------: |
| While a removal is pending, does a read show the state before or after it; can it still fail? | Hetzner, Route 53, Google Cloud DNS, Cloud.ru |      40      |
| Is a JWT accepted whose `iat` is ahead of the identity service's clock?                       | Google Cloud DNS                              |      41      |
| The syntax of the listing `filter`, and whether the record listing takes one                  | Cloud.ru                                      |      42      |
| The `error.code` of a `404` for a missing zone and of one for a missing record set            | Azure DNS                                     |      39      |
| How far `X-Ovh-Timestamp` may be off, and the refusal of one that is                          | OVHcloud                                      |      37      |
| Do the domain and record routes need `sharing_id` for a domain of another organization?       | Gandi                                         |      35      |
| How the `name` filter of the record listing matches (exactness, letter case, the apex)        | DNSimple                                      |      34      |

A provider moves to "Verified against the live API" in `PROVIDERS.md`, and its `verified` flag turns
true, only by the maintainer's commit after these tests passed.

### 12.6 Gates

`cargo fmt --check`; `cargo clippy --all-features --all-targets` with warnings denied;
`cargo deny check`; `cargo test --all-features`; `cargo hack check --each-feature`,
`cargo hack clippy --each-feature --all-targets -- -D warnings` and
`cargo hack test --each-feature`, which take every feature by itself, the private ones included
(section 9.2), plus the no-feature build; `cargo doc` with warnings denied; a build with the MSRV
toolchain. The lints run with every feature alone as well as with all of them because a build with
one feature is where shared code goes unused or an import is missing, which the build with all
features cannot show; that run is part of the gates before every commit (`AGENTS.md`); `cargo doc`
and the MSRV build are run before every release. Run from `dev/`, the `cargo hack` commands go
through both crates of the workspace, so every feature of `zonewright-mock` (section 12.1) is built
and tested by itself as well, and so is the mock crate with no feature, which then holds the change
reports alone. Workspace lints: `unsafe_code = "deny"`, `missing_docs = "deny"`, and, for the
`zonewright` crate, the clippy lints `unwrap_used`, `expect_used`, `panic`, `unreachable`, `todo`,
`unimplemented`, `indexing_slicing`, `dbg_macro`, `print_stdout` and `print_stderr` denied in
library code (`zonewright-mock` does not inherit the workspace lints; it sets `unsafe_code` and
`missing_docs` itself); `clippy.toml` allows unwrap, expect, panic, indexing, `dbg!` and printing in
test code. The gates are run by hand from `dev/`; no CI configuration is part of the repository.

Release order, when the maintainer publishes: `zonewright-mock` first
(`cargo publish -p zonewright-mock`), then, once the index serves that version, `zonewright`, whose
dev-dependency on `zonewright-mock` does not resolve before; a `--dry-run` of `zonewright` before
the mock is published fails for that reason.

One test file checks promises about the build rather than behavior: `tests/feature_isolation.rs`
asks `cargo tree --offline` what a build with the feature `inspector` alone depends on and reads the
`hickory-proto` requirement from the manifests (section 9.5). It runs in every test run, whatever
features that run was built with, and needs the `cargo` that runs the tests and the registry cache a
build has filled; it does not use the network.

Two public features change which transport tests exist. The SOCKS5 tests (`src/http/proxy.rs`,
`src/http/proxy_tests.rs`, `tests/transport.rs`) are compiled with `socks`, and the tests of the
platform verifier (its construction and a host without CA certificates, `src/http/tls.rs` and
`src/http/tests.rs`) with `platform-verifier`; without the feature, tests that the refusal is
`Error::Config` naming the feature are compiled instead. `cargo test --all-features` runs the first
kind, `cargo test --features <one provider>` the second. The trust tests use certificate authorities
generated at test time and the compiled-in roots only; nothing connects to a real host, and the
tests of the Russian root (`src/http/roots.rs`) read the file in the crate and never compare its
expiry with the current date.
