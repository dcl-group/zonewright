# zonewright

`zonewright` is a Rust crate for managing DNS zones at DNS hosting providers: one code base for "how
to read and change records at provider X". It offers provider clients, record operations (list
zones, read the records of a zone, create, change, delete), the TXT value operations that the DNS-01
ACME challenge needs, a connection check, DNS-01 helpers, and an optional inspector that observes
DNS at authoritative name servers and resolvers.

The crate deliberately decides nothing. What records should exist, and when they change, is the
business of the application that uses it. It has no persistence (it keeps nothing on disk, and the
application passes configuration and credentials in when it builds a client), no ACME orders, no
desired-state diffing, no scheduling, no audit and no metrics.

## Status

Version 0.5.2. The provider clients are implemented and tested against mocks. Eleven clients are
verified against the live API: Selectel v2, Gcore, Yandex Cloud, Yandex 360, nic.ru, reg.ru, Timeweb
Cloud, Porkbun, Cloudflare, DigitalOcean and GoDaddy; the other clients are not yet.

[`PROVIDERS.md`](https://github.com/dcl-group/zonewright/blob/main/PROVIDERS.md) is the single list
of providers, with the state of each client and the definition of "verified". Each provider reports
its capabilities at run time (`Provider::capabilities`), and a client answers an operation it does
not support with an `Unsupported` error rather than failing in some other way.

For `rfc2136`, `list_rrsets` reads the zone by zone transfer (AXFR over TCP, signed with the TSIG
key), so the key must be allowed to transfer the zone. An application that lists records wherever
`Capabilities::list_rrsets` is true sends AXFR queries to such a server, which some name servers log
as refused transfers. The details are in `PROVIDERS.md`.

Some providers put records of their own at a name when a client creates a record there.
`Capabilities::provider_added_records` lists them, each with its type, its data where it is fixed
(`ProviderAddedRecord::data`, canonical text) and when it appears (`AddedWhen`). The client never
removes them. An application that wants a name to hold only its own records reads the rrsets of the
name after a create and removes what it does not want with `remove_txt_value` or `delete_rrset`. The
one such provider is Timeweb Cloud: a create at a name that needs a new subdomain, an A record of a
mail host for example, leaves the TXT record `v=spf1 include:_spf.timeweb.ru ~all` there.

## Installation

```toml
[dependencies]
zonewright = { version = "0.5", features = ["cloudflare", "inspector"] }
```

The examples below also use `secrecy` (`SecretString`, which the crate does not re-export) and
`#[tokio::main]`:

```toml
secrecy = "0.10"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

No feature is enabled by default. A provider that is not compiled in is still a valid `ProviderId`;
building a client for it returns an `Error` of kind `NotCompiled`.

| Feature             | Enables                                                                |
| ------------------- | ---------------------------------------------------------------------- |
| one per provider    | The client of that provider, named by its ID (`cloudflare`, `route53`) |
| `all-providers`     | Every provider client                                                  |
| `inspector`         | The propagation inspector                                              |
| `socks`             | SOCKS5 proxies (`socks5://`, `socks5h://`) in `ContextOptions::proxy`  |
| `platform-verifier` | The operating system's trust store, as `TrustRoots::Platform`          |

The provider IDs are listed in
[`PROVIDERS.md`](https://github.com/dcl-group/zonewright/blob/main/PROVIDERS.md).

## Usage

There are two ways to build a client, and they give the same result. The examples in this file need
the features `cloudflare` and `inspector`, as in the installation snippet above.

### A client from typed values

Every provider has a module under `zonewright::providers` with its client, a settings struct and a
credentials struct. This is the way to build a client when the code knows which provider it talks
to.

```rust,no_run
use secrecy::SecretString;
use zonewright::providers::cloudflare::{Cloudflare, CloudflareConfig, CloudflareCredentials};
use zonewright::{
    AddOutcome, Context, ContextOptions, DomainName, Error, ErrorKind, Provider, Txt, dns01,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = Context::new(ContextOptions::default())?;

    let credentials =
        CloudflareCredentials::new(SecretString::from("placeholder-not-a-real-token"));
    let provider = Cloudflare::new(CloudflareConfig::default(), credentials, &ctx)?;

    let zone = DomainName::parse("example.org")?;
    let report = provider.check([&zone]).await?;
    println!(
        "credentials verified: {}, zone visible: {}",
        report.credentials_verified,
        report.zones.iter().all(|z| z.found),
    );

    // DNS-01: add one value to _acme-challenge.www.example.org without touching other values,
    // then remove only that value.
    let name = dns01::challenge_name(&DomainName::parse("www.example.org")?)?;
    let value = Txt::new("placeholder-challenge-digest")?;

    match provider.add_txt_value(&zone, &name, &value, None).await {
        Ok(AddOutcome::AlreadyPresent) => println!("the value was already there"),
        Ok(outcome) => println!("added: {outcome:?}"),
        Err(e) => return Err(explain(&e).into()),
    }

    // ... wait for propagation, let the CA validate ...

    provider.remove_txt_value(&zone, &name, &value).await?;
    Ok(())
}

fn explain(e: &Error) -> String {
    match e.kind() {
        ErrorKind::Auth | ErrorKind::Forbidden => format!("check the credentials: {e}"),
        ErrorKind::ZoneNotFound => format!("the account does not see the zone: {e}"),
        // RateLimited, Conflict and Transient: repeating the operation later can succeed.
        _ if e.is_retryable() => format!("try again later: {e}"),
        kind => format!("{kind}: {e}"),
    }
}
```

A failed write is not always a write that did not happen. `Error::maybe_applied()` tells the two
apart: `false` means that the call certainly changed nothing at the provider (the request was never
sent, or the provider refused it), `true` that the outcome is unknown (a timeout or a broken
connection after the request was written, a 5xx answer, an answer that cannot be interpreted, a
provider-side operation that was still running). An application that gives up after a failed
`add_txt_value` therefore removes the value when the flag is set and has nothing to remove when it
is not. The flag belongs to the call, and an error of any kind can have it: where a write takes
several requests (`Capabilities::atomic_rrset_write` is false), a refusal of a later request says
`true`, because the earlier ones were applied, and so does the refusal of a repeated delete whose
first attempt got no answer. Beget, reg.ru and nic.ru answer a refused write with status 200 and say
in the body that it failed; such a refusal says `true` as well.

`AnyProvider::from(provider)` turns the client into `AnyProvider`, the enum over all providers, for
code that handles several of them through one type.

### A client from stored configuration

An application that lets its users add provider accounts keeps each account in its own storage, and
since every provider has different fields, what it keeps is a provider ID as a string, a JSON object
of settings and a JSON object of credentials. `AnyProvider::from_json` builds the client from
exactly these three values, so the application needs no `match` over providers and no change to its
code when a new provider is added. It deserializes the two objects into the provider's settings and
credentials structs and calls the same `new`.

```rust,no_run
use secrecy::SecretString;
use zonewright::{AnyProvider, Context, Error, ProviderId};

// `id`, `settings` and `credentials` are what the application stored for one account,
// for example "cloudflare", "{}" and {"api_token": "..."}. Called once per account: the
// application keeps the client it returns, for example in an `Arc`.
fn client_of_account(
    id: &str,
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<AnyProvider, Box<dyn std::error::Error>> {
    let id: ProviderId = id.parse()?;
    match AnyProvider::from_json(id, settings, credentials, ctx) {
        Ok(provider) => Ok(provider),
        // The ID is valid, but this build does not include that provider's feature.
        Err(Error::NotCompiled { .. }) => Err(format!("{id} is not in this build").into()),
        Err(e) => Err(e.into()),
    }
}
```

`ProviderId` is an enum; its string form is stable, because applications persist it, and every ID
parses in any build, whatever features are enabled. The credentials are passed as one `SecretString`
holding the JSON text, so a secret is never held in a plain string on its way to the client.
`ProviderId::meta` describes the settings and credentials fields of a provider, for an application
that builds its account form from them: the kind of every field (`FieldKind`: text, a URL, an
integer or a TTL with bounds, a JSON document), and in `ProviderMeta::constraints` the rules that
involve several fields, such as "exactly one of `project_id` and `project_name`".
`ProviderMeta::violated_constraints` checks a set of filled-in keys against them before the form is
sent. The enums of the metadata are `#[non_exhaustive]`; the documentation of each says how to read
a variant a later version adds. A client sends its credentials to a URL setting such as an endpoint,
so only someone trusted with the credentials should be able to set it.

For GoDaddy, use provider ID and feature `godaddy`, settings `{}` for the default `base_url`
`https://api.godaddy.com/v3/domains` and TTL of 600 seconds, and credentials
`{"api_token":"<personal access token>"}`. The token needs DNS Management permission and the
`domains.domain:read` and `domains.dns:update` scopes. Authenticated live read and listing requests
worked, but an SOA listing returned a placeholder with empty data, initially causing a parse
failure. For that placeholder, `get_soa` exposes its TTL only and record listing skips it; full SOA
data, if supplied, is read by `get_soa`.

GoDaddy record operations support A, AAAA, CAA, CNAME, MX, SRV and TXT writes; NS is read only. TXT
writes are limited to 1–256 bytes of printable ASCII or tab, excluding values wrapped in double
quotes. TXT strings are not kept. Live probes saw the servers strip a surrounding quote pair and
serve a 256-byte value in strings of 255 and 1 bytes. Details and limits are in `PROVIDERS.md`.

Build one client per stored account and keep it for as long as the account's settings and
credentials stay the same; do not build one for every call. A client holds what it has learned: the
zone identifiers it looked up, the access token it obtained, the spacing of its requests
(`min_request_interval_ms` of Beget, EdgeCenter, nic.ru, Porkbun, reg.ru and Timeweb Cloud, and
`min_write_interval_ms` of deSEC, which spaces its writes to one domain) and, at OVHcloud, the
record of writes that no refresh has published yet. A new client looks the zones up and obtains a
token again, is not spaced against the requests of another client of the same account, and does not
know of a refresh an earlier client owed. The per-name locks belong to the `Context`, so clients
built from one context still take their turns on a name.

`Error::kind` returns an `ErrorKind` with a stable snake_case identifier (`ErrorKind::as_str`) that
an application can map to its own error codes. `ErrorKind::ALL` lists every kind, so that a test of
that mapping notices a kind added by a newer version. `Error::detail` returns the text of the error
without the prefix of its kind, for the kinds that carry one: bounded, without control characters,
and scrubbed of the client's secrets.

### TXT strings, the SOA and the apex NS

A TXT record is its joined value by default: `"ab" "cd"` and `"abcd"` are the same value, as every
DNS-01, SPF or DKIM use means it. A record whose strings are its meaning, such as a DNS-SD attribute
list (RFC 6763 section 6), is written and read in the kept reading, where the provider offers it
(`Capabilities::txt_boundaries`); elsewhere such a call is `Error::Unsupported` before any request.
The SOA of a zone is read with `get_soa` and changed field by field with `update_soa`, where
`Capabilities::soa_fields` names the field; the call reads the fields again after the write and
reports a field the provider did not take. Which provider offers the kept reading, which SOA fields
and the apex NS write is in
[`PROVIDERS.md`](https://github.com/dcl-group/zonewright/blob/main/PROVIDERS.md), table
"Record-level extras".

```rust,no_run
use zonewright::{
    CharacterStrings, DomainName, Expect, Provider, ProviderId, RecordType, RrSet, RrsetTtl,
    SetOutcome, SoaField, SoaFields, TxtBoundaries,
};

async fn printer_and_soa(
    provider: &impl Provider,
    zone: &DomainName,
) -> Result<(), Box<dyn std::error::Error>> {
    let caps = provider.capabilities();
    if caps.keeps_txt_boundaries() {
        let name = DomainName::parse("printer._ipp._tcp.example.org")?;
        // Two short strings: a form every kept client writes (nic.ru writes two strings only up to
        // 19 octets joined by `" "`, the longest seen served as listed; `PROVIDERS.md`).
        let attributes = CharacterStrings::new(["txtvers=1", "rp=lp/1"])?;
        let set = RrSet::new_txt_kept(name.clone(), None, [attributes])?;
        provider.set_rrset(zone, &set, Expect::Any).await?;
        let read = provider
            .get_rrset_with(zone, &name, RecordType::TXT, TxtBoundaries::Kept)
            .await?;
        assert!(read.is_some_and(|read| read.same_records(&set)));
    }
    if caps.can_update_soa(SoaField::Minimum) {
        let before = provider.get_soa(zone).await?;
        println!("negative answers are cached for {:?} s", before.minimum);
        // One hour: reg.ru takes whole hours only, Gcore at most 3600 s, DigitalOcean at least
        // 300 s; 3600 was seen taken at each of them.
        let mut update = SoaFields {
            minimum: Some(3600),
            ..SoaFields::default()
        };
        // Gcore and DigitalOcean set MINIMUM and the TTL of the SOA with one member of their API:
        // an update there names both, with one value (`Capabilities::soa_fields`).
        if matches!(provider.id(), ProviderId::Gcore | ProviderId::DigitalOcean) {
            update.ttl = Some(RrsetTtl::from_secs(3600)?);
        }
        let outcome = provider.update_soa(zone, &update).await?;
        assert!(matches!(outcome, SetOutcome::Replaced | SetOutcome::Unchanged));
    }
    Ok(())
}
```

The NS rrset at the zone apex says which servers answer for the zone; a wrong set can make the zone
unreachable, and the crate does not compare it with the delegation in the parent zone. It is written
with `set_rrset` only where `Capabilities::apex_ns` allows it, and only under `Expect::Matches` of
the set as read; elsewhere the write is `Error::Unsupported`, and a delete of it is always
`Error::InvalidInput`. The SOA rrset is never written with `set_rrset`.

A DS rrset (`RecordType::DS`, typed view `Ds`) is data of the parent zone, at the name of a
delegation: it is written into the parent zone at the child's name, where a provider lists DS in
`Capabilities::record_types`. A `set_rrset` of one at the zone apex is `Error::InvalidInput`. To
pick the zone from an application's list, select it with the name's parent:
`dns01::select_zone(&name.parent()?, &zones)`.

### Inspector

With the `inspector` feature, `zonewright::inspector::Inspector` discovers the authoritative name
servers of a zone, asks any record type at one server or at every server of the zone, and waits
until an expectation holds (a value is present, the rrset is exactly a given set, or a value is
absent) at all of them, reporting per name server. A name server that cannot be asked is reported,
with the reason, and never counts as agreeing. It needs a `tokio` runtime with the I/O and time
drivers enabled and holds no secrets.

```rust,no_run
use std::time::Duration;
use zonewright::inspector::{
    Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, WaitOptions,
};
use zonewright::{DomainName, RecordType, Txt};

async fn wait_for_txt() -> Result<(), Box<dyn std::error::Error>> {
let inspector = Inspector::new(InspectorConfig::default())?;
let zone = DomainName::parse("example.org")?;
let name = DomainName::parse("_acme-challenge.example.org")?;
let value = Txt::new("placeholder-challenge-digest")?.to_data()?;

let expectation = Expectation::new(
    Question::new(name, RecordType::TXT),
    Condition::Present(vec![value]),
);
match inspector
    .wait(&zone, &[expectation], &WaitOptions::new(Duration::from_secs(120)))
    .await
{
    Ok(report) => println!("every name server agrees after {:?}", report.elapsed),
    Err(InspectorError::Timeout { report, .. }) => {
        for server in &report.servers {
            match server.server.not_asked {
                Some(reason) => println!("{:?}: not asked: {reason}", server.server.name),
                None => println!("{:?}: satisfied = {}", server.server.addr, server.satisfied),
            }
        }
    }
    Err(err) => return Err(err.into()),
}
Ok(())
}
```

A name server that cannot be asked (no address in the configured address families, or an address the
policy refuses) is reported with its reason and, by default, keeps the wait from succeeding. Set
`WaitOptions::ignore_unaskable_name_servers` to wait only for the name servers that can be asked;
`Report::unaskable_ignored` then says how many were left out.

A question the host cannot send at all, because it has no route to the address (an IPv6 address on a
host without working IPv6, with `IpFamilies::Both`), is `Answer::Failed` with the network error by
default, like before. With `InspectorConfig::report_no_route` it is `Answer::NotAsked(NoRoute)`
instead, told apart from a server that is asked and stays silent (`Timeout`), and
`ignore_unaskable_name_servers` then also leaves out a server none of whose questions in the round
could be sent; `Report::no_route_ignored` counts them. A name server with an IPv4 address that
answers is still waited for at that address.

The inspector's types can gain fields: `Question` and `Expectation` are built with `new`, and a
pattern that names a variant of `InspectorError`, or `Answer::Records`, ends in `..`.
`InspectorError::is_retryable()` says whether repeating the call can succeed without a change of the
configuration, the request or the zone's delegation; for a `Timeout` it is false when the report
holds a name server that was waited for and cannot be asked.

`InspectorConfig` bounds what one call may ask: `max_questions` (default 32, at most 256) per call
and `max_questions_per_round` (default 1024) for the servers × questions of one round. Answers must
carry the AA flag; `accept_static_without_aa` lifts that for the servers of a static list only, for
example a test DNS server that never sets it.

Some authoritative servers answer SERVFAIL to a share of the questions and the rest correctly, and a
wait needs every server to agree in the same round. `InspectorConfig::servfail_retries` (default 0,
at most 3) asks a question that a name server answered with SERVFAIL again at once at that server,
within the round, up to that many times; the question and its repeats share one `query_timeout`, so
a round takes no longer than before, and `ServerReport::servfail_retries` counts the repeats.
Discovery and the resolvers are never repeated.

A question to a server is one UDP datagram, sent a second time without EDNS when half of
`InspectorConfig::query_timeout` has passed without an answer, and asked over TCP when the answer is
truncated; all of it stays within `query_timeout`. The resolvers and the name servers of a static
list are the application's choice, loopback and private addresses included; `Inspector::new` refuses
only an address no query can be sent to (port 0, the unspecified address, a multicast address), with
`InspectorError::Config`.

#### Readiness And DNS-01

`wait_ready` adds an optional readiness policy to an authoritative wait for one expectation of any
record type. For a delegated DNS-01 challenge, use the zone and TXT owner at the provider that
actually holds the TXT records, its `ProviderId::meta().recommended_readiness()`, and the original
challenge name before CNAME following. For example, after adding both values at `owner` in `zone`:

```rust,no_run
use std::time::Duration;
use zonewright::inspector::{Condition, Expectation, Inspector, Question, WaitOptions};
use zonewright::{DomainName, ProviderId, RecordType, Txt};

async fn ready(
    inspector: &Inspector,
    txt_provider: ProviderId,
    zone: &DomainName,
    owner: &DomainName,
    original_name: &DomainName,
) -> Result<(), Box<dyn std::error::Error>> {
    let expectation = Expectation::new(
        Question::new(owner.clone(), RecordType::TXT),
        Condition::Present(vec![
            Txt::new("placeholder-digest-one")?.to_data()?,
            Txt::new("placeholder-digest-two")?.to_data()?,
        ]),
    );
    let policy = txt_provider.meta().recommended_readiness();
    let timeout = txt_provider.meta().default_propagation_timeout
        .unwrap_or(Duration::from_secs(300));
    let options = WaitOptions::new(timeout);
    let report = inspector.wait_ready(zone, &expectation, original_name, &policy, &options).await?;
    println!("ready after {:?}", report.elapsed);
    Ok(())
}
```

One `Present` requires both values in the same answer and allows extra TXT values. With a nonzero
policy, each round first checks the authoritative servers; only after that stage succeeds does it
query the original name for the expectation's record type through the first `required_resolvers`
configured resolvers, selected in advance. The caller chooses resolvers with the desired operator
diversity. Full agreement starts one `stable_for` window when the round completes; success requires
another successful poll started no earlier than the window's end. With zero `stable_for`, the first
full agreement succeeds. A failed round resets the window rather than extending it; losing a
previously counted name server fails the authority stage and skips the resolver stage. This is a
check of sampled answers, not a guarantee of what other servers or a CA will see.

The recommendation is 60 seconds and two resolvers for Yandex 360, zero and zero for other
providers. It is separate from `default_propagation_timeout` (3360 seconds for Yandex 360), not an
extra sleep to add to that timeout. `ReadinessPolicy::new` lets the caller choose another policy;
zero and zero preserves the legacy wait without additional TXT queries. A nonzero policy uses a
strict timeout including discovery, also bounded by an earlier `Within` deadline; it can expire
before the first round. `wait_ready_at` uses a previously discovered server list; both methods are
also available on `Within`. On timeout or stop during the wait, a bounded diagnostic report
distinguishes skipped work from a query that timed out: `ResolverReport::answer` is `None` when the
recursive stage was skipped. `Report::readiness` contains readiness details when present; a
discovery failure or stop retains its existing error without a wait report. For readiness,
`max_questions` counts one authority question plus one recursive question if resolvers are required;
`max_questions_per_round` counts sendable name servers plus the required resolvers. Ordinary `wait`
is unchanged.

#### Finding the name servers

`InspectorConfig::discovery` chooses how the name servers of a zone are found:

| `NsDiscovery`      | The name servers come from                                                     |
| ------------------ | ------------------------------------------------------------------------------ |
| `Recursive`        | the resolvers of `InspectorConfig::resolvers` (the default; three public ones) |
| `Static(servers)`  | the list the application gives, used as given                                  |
| `from_root()`      | the delegations, followed from the root servers down to the zone; no resolver  |
| `Iterative(roots)` | the same, starting at root hints of the application's choice                   |

Discovery from the root asks the root servers, then the servers each referral names, until a server
of the zone gives the zone's NS set with authority; the address of every name server is established
the same way. Nothing a resolver has cached is involved, and no third party is asked about the zone.
Glue only shows the way down: it is used for names the referring server answers for, in the address
families of `InspectorConfig::ip_families`, and only where the address policy accepts the address. A
discovery asks at most 160 questions, within `discovery_timeout`. The root hints compiled into the
crate are `inspector::ROOT_SERVERS`.

The inspector remembers the delegations below the top-level domains that a discovery from the root
followed, for later discoveries: each for at most 30 s, and no longer than the smallest TTL of its
referral and `InspectorConfig::ns_cache_ttl`; at most 512. A check of many names in one zone then
asks the servers of its top-level domain once. Every discovery still asks a root server first and
judges that answer as before. A remembered delegation is used only when that discovery's root gives,
as glue, the address of the top-level server it was learned through, and only delegations reached
from there through glue alone are remembered, so what an interceptor at the configured root hint
addresses said is not used after it through the memory (lists cached while it was there are kept for
`ns_cache_ttl`, as in 0.4.0). A delegation is used for at most 30 s; a list found through it lives
in the list cache as in 0.4.0, no longer than `ns_cache_ttl` from when the oldest delegation behind
it was learned; so what a server answering at top-level or zone addresses said is bounded by
`ns_cache_ttl` after it said it, as without the memory. While the delegations do not change, a
discovery returns what it returns without the memory, unless without it the discovery would run out
of its 160 questions or its `discovery_timeout`; a changed delegation is followed at most 30 s after
it was learned, and a list found through it is kept until `ns_cache_ttl` after then. `ns_cache_ttl`
zero turns it off with the list cache.

The crate does not fall back from the root to the resolvers on its own. A discovery that fails says
why in `InspectorError::NoNameServers { cause, .. }`: `DiscoveryFailure::RootUnreachable` when no
root server gave a usable answer (none answered, or the network answers DNS itself, also when it
answers with authority from local data: a root server answers with authority only for the root
zone's own names, for `root-servers.net` and with NXDOMAIN for a top-level domain that does not
exist), `NotDelegated` when a server answered with authority that the name is not a delegated zone,
`TimedOut`, or `Other`. The application decides what follows; `Inspector::query_recursive` asks the
configured resolvers, which discovery from the root does not use. With `RootUnreachable`, the field
`answered_unlike_a_root` of `NoNameServers` is true when something answered at a root address with a
message a root server does not send (a network that answers DNS itself), and false when the root
addresses stayed silent; it says what was seen, not who sent it.

#### One source and one deadline for a check

`Inspector::discover` returns the name servers of a zone together with where the list came from
(`NsSource::Static`, `Recursive` or `Iterative`). `observe_at` and `wait_at` then ask exactly those
servers, without discovering again, so a check made of several calls reads every row from one list;
`Report::source` names the source of a wait. `Inspector::within(budget)` gives a group of calls one
deadline: discovery, the questions, a wait, and the links of a CNAME chain followed through it. A
wait through it (`Within::wait`, `Within::wait_at`) ends at the earlier of its own timeout and the
deadline, and `Report::deadline_reached` says when it was the deadline.

```rust,no_run
use std::time::Duration;
use zonewright::dns01::follow_cname;
use zonewright::inspector::{
    Answer, DiscoveryFailure, Inspector, InspectorConfig, InspectorError, NsDiscovery, Question,
};
use zonewright::{DomainName, RecordType};

async fn check_zone() -> Result<(), Box<dyn std::error::Error>> {
let mut config = InspectorConfig::default();
config.discovery = NsDiscovery::from_root();
let inspector = Inspector::new(config)?;
let zone = DomainName::parse("example.org")?;
let questions = [
    Question::new(zone.clone(), RecordType::MX),
    Question::new(DomainName::parse("_dmarc.example.org")?, RecordType::TXT),
];

// Eight seconds for everything this check asks.
let check = inspector.within(Duration::from_secs(8));
let chain = follow_cname(&check, &DomainName::parse("mail.example.org")?, 8).await;
match check.discover(&zone).await {
    Ok(servers) => {
        println!("name servers found through {}", servers.source());
        for (server, answers) in check.observe_at(&servers, &questions).await? {
            for (question, answer) in questions.iter().zip(&answers) {
                let said = match answer {
                    Answer::Records { records, .. } => format!("{} value(s)", records.len()),
                    Answer::NoData | Answer::NxDomain => "no such record".to_owned(),
                    Answer::Cname(target) => format!("an alias of {target}"),
                    other => format!("no answer to go by: {other:?}"),
                };
                println!("{:?} {} {}: {said}", server.addr, question.name, question.rtype);
            }
        }
    }
    Err(InspectorError::NoNameServers { cause: DiscoveryFailure::RootUnreachable, .. }) => {
        // The application's choice: ask the configured resolvers and say so.
        for (resolver, answer) in check.query_recursive(&questions[0]).await {
            println!("resolver {resolver}: {answer:?}");
        }
    }
    Err(err) => return Err(err.into()),
}
if check.remaining().is_zero() {
    println!("the budget ran out: rows without an answer may only have been cut short");
}
# let _ = chain;
Ok(())
}
```

#### Stopping a check on shutdown

The inspector observes the same `StopSignal` an application gives its provider clients through
`Stoppable`: `inspector.with_stop(signal)`, or `inspector.within(budget).with_stop(signal)` for a
budget too, is a view whose calls end at their next safe point once the signal fires or its deadline
passes: at the start, before each question and while it is in flight, in a discovery (which caches
nothing then), before each round of a wait and in the pause between rounds, and before each name of
a chain. A stopped call keeps what it gathered:
`InspectorError::Stopped { cause, report, rows, .. }` holds the last round of a wait (`report`) or
the rows of an observation (`rows`), `resolve` ends with `ChainEnd::Stopped` and the links walked,
and a question the stop cut is `Answer::Stopped`. Whichever comes first, the budget of `within` or
the signal, ends the call, and the result says which.

```rust,no_run
use std::time::Duration;
use zonewright::inspector::{
    Condition, Expectation, Inspector, InspectorConfig, InspectorError, Question, WaitOptions,
};
use zonewright::{DomainName, RecordType, StopSignal, Txt};

async fn wait_until_shutdown(shutdown: StopSignal) -> Result<(), Box<dyn std::error::Error>> {
let inspector = Inspector::new(InspectorConfig::default())?;
let zone = DomainName::parse("example.org")?;
let expectation = Expectation::new(
    Question::new(DomainName::parse("_acme-challenge.example.org")?, RecordType::TXT),
    Condition::Present(vec![Txt::new("placeholder-challenge-digest")?.to_data()?]),
);
let check = inspector.within(Duration::from_secs(600)).with_stop(shutdown);
match check.wait(&zone, &[expectation], &WaitOptions::new(Duration::from_secs(600))).await {
    Ok(report) => println!("published after {} rounds", report.rounds),
    Err(InspectorError::Stopped { cause, report, .. }) => {
        println!("stopped ({cause}); last round: {:?}", report.map(|r| r.rounds));
    }
    Err(err) => return Err(err.into()),
}
Ok(())
}
```

What one server said is an `Answer`, and its variants keep "there is no such record" apart from "no
answer was obtained":

| `Answer`                       | Meaning                                                                                                             |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------- |
| `Records { ttl, records, .. }` | the rrset, values in canonical text, sorted, without duplicates                                                     |
| `NoData`                       | the name exists and has no rrset of the type                                                                        |
| `NxDomain`                     | the name does not exist                                                                                             |
| `Cname(target)`                | the name is an alias; the server did not answer the question itself                                                 |
| `Refused`                      | the server refused the question                                                                                     |
| `ServFail`                     | the server failed to answer                                                                                         |
| `NotAuthoritative`             | an answer without the AA flag, or a referral: the server does not hold the zone                                     |
| `Timeout`                      | no answer within `query_timeout`, or before the deadline of `within`                                                |
| `Failed(text)`                 | another response code, a malformed message, a network error                                                         |
| `NotAsked(reason)`             | the server was not asked (no address in the families, an address refused, or with `report_no_route` no route to it) |
| `Stopped`                      | the call's `StopSignal` fired before the answer arrived (below)                                                     |

Only the first three say something about the record; the rest satisfy no expectation, absence
included. A TXT value is one value whatever character-strings it was served in; for diagnosis,
`Records { served_txt, .. }` lists for each TXT record the value and the lengths of its strings as
served (`TxtStrings`). It is not compared: two answers that differ only there are equal. The
inspector reads any record type: values are `RecordData` in the same canonical text a provider
client returns, including PTR and NS in zones under `in-addr.arpa` and `ip6.arpa`.

#### The zone of a name, and CNAME chains

`Inspector::discover` takes a zone apex. For a name whose zone is not known (a mail exchanger, a PTR
name, a subdomain), `Inspector::discover_zone_of(name)` finds the zone and its name servers in one
call, in every discovery mode; `Discovery::zone()` of the result is the apex. The name does not have
to exist, and a name below a delegated child zone belongs to the child.

`Inspector::discover_zone_for(&question)` finds the zone whose servers answer a question. It is the
same as `discover_zone_of` except for DS, whose rrset is served by the parent zone: for a DS
question at a delegation it returns the parent zone and its servers, which is where a check of a DS
set has to ask. A DS question at the apex of the zone that `observe` or `wait` asks is refused.

`Inspector::resolve(question)` asks a question at the name servers and follows CNAME records, also
into other zones, up to `InspectorConfig::max_cname_links` links (default 8). The result lists every
name asked with its zone, the source of the server list and the answer of each server, so a check
can show where an answer came from:

```rust,no_run
use std::time::Duration;
use zonewright::inspector::{ChainEnd, Inspector, InspectorConfig, NsDiscovery, Question};
use zonewright::{DomainName, RecordType};

# async fn check() -> Result<(), Box<dyn std::error::Error>> {
let mut config = InspectorConfig::default();
config.discovery = NsDiscovery::from_root();
let inspector = Inspector::new(config)?;
let host = DomainName::parse("www.example.org")?;
// Ten seconds for the whole chain.
let found = inspector
    .within(Duration::from_secs(10))
    .resolve(&Question::new(host, RecordType::A))
    .await?;
for link in &found.links {
    println!("{} is in {} (servers from {})", link.name, link.zone(), link.source());
    if !link.servers_agree() {
        println!("  the servers of {} do not agree", link.zone());
    }
    for (server, answer) in &link.answers {
        println!("  {:?}: {answer:?}", server.addr);
    }
}
match &found.end {
    ChainEnd::Answered => { /* found.answers() are the rows of the last name */ }
    other => println!("the chain did not end in an answer: {other:?}"),
}
# Ok(())
# }
```

With discovery from the root, a zone that is delegated to servers none of which answers for it is
still a list, the one its parent holds, so that the rows can say what is wrong.
`Discovery::from_delegation()` and `Report::from_delegation` are true for such a list; an
application that requires the zone's own NS set checks them.

A name server whose address is in a private range is not asked by default: it is a row with
`NameServer::not_asked` set, and `Answer::NotAsked(reason)` in a round, in a report and in a link.
`InspectorConfig::allow_private_addresses` lets the private ranges be asked.

With discovery from the root, `InspectorConfig::root_unreachable_ttl` (off by default; 60 s is a
reasonable value) makes the inspector remember that the root was found unreachable, so that an
application that falls back to resolvers pays the timeouts once per period and not once per check; a
remembered failure has `remembered: Some(age)` in `InspectorError::NoNameServers`.
`Inspector::root_unreachable()` returns that age, or `None`, without asking anything; a root server
that answers a discovery already under way ends the period early.

#### Test stands

To send every question of the inspector to one stub DNS server, make the stub the only entry of
`InspectorConfig::resolvers` and the only server of `NsDiscovery::Static`, and set
`accept_static_without_aa` if the stub never sets the AA flag. Discovery then asks nobody, the
rounds and waits ask the stub, and the CNAME lookup and `query_recursive` ask the stub as the
resolver; the inspector has no other address to send to. `discover_zone_of` and `resolve` ask the
stub which zone a name belongs to, so for them the stub has to answer a SOA question with the zone's
SOA record, in the answer or in the authority section of a negative answer. Root hints are a setting
too (`NsDiscovery::Iterative(vec![stub])`) for a test of the descent itself; what a referral names
is asked on port 53 and through the address policy, as in production. A stub given as a root hint is
held to what a root server answers with authority (the root and top-level names, names under
`root-servers.net`, NXDOMAIN with the root's SOA): a stub that answers `mail.example.org` with
authority itself is taken for a network that intercepts DNS, and the discovery fails with
`RootUnreachable`. Such a stub belongs in `NsDiscovery::Static`. The crate `zonewright-mock` has
such a server (`dns::DnsMock`).

#### What the feature brings into a build

Two promises to an application that enables `inspector` and no provider:

- The build holds no HTTP stack, no TLS stack and no provider code: no `reqwest`, `hyper`, `rustls`,
  `aws-lc-rs`, `ring` or OpenSSL, and nothing that needs a C compiler. Its dependencies are
  `hickory-proto` (message encoding only), `futures-util`, `fastrand`, `tracing` and `tokio` with
  sockets, on top of the crate's core. Check it with
  `cargo tree -p zonewright --no-default-features --features inspector -e normal`; a test of the
  crate runs the same command.
- The requirement on `hickory-proto` is a compatible range (`"0.26.3"`, that is `^0.26.3`), never a
  pinned version, so an application that itself depends on a later `0.26` release resolves one copy.
  No `hickory` type appears in the crate's public API. A move to the next incompatible `hickory`
  line comes with a release that raises the crate's second version number.

### DNS-01 for a delegated challenge

When `_acme-challenge.www.example.org` is a CNAME into another zone, the TXT value belongs at the
end of the chain, possibly at another provider. The helpers in `zonewright::dns01` cover the three
steps; none of them talks to a provider:

1. `dns01::challenge_name(&identifier)` gives the challenge name (a leading wildcard label is
   dropped).
2. `dns01::follow_cname(&lookup, &name, max_links)` follows the CNAME records and returns a
   `CnameChain`; `chain.effective()` is the name to write at. `lookup` is anything that implements
   `dns01::CnameLookup`; with the `inspector` feature the `Inspector` does. It asks all its
   resolvers at the same time and takes the answer of the first two, in the order of
   `InspectorConfig::resolvers`, that give one, when they agree. A resolver that does not answer or
   refuses the question is passed over. Two answers that differ are an error, and so is an answer
   that arrives and cannot be read, which the other resolvers do not outvote: where a challenge is
   published is not decided on one resolver's word.
3. `dns01::select_zone(&effective, &zones)` picks, from the application's own list of
   `(zone, payload)` pairs, the zone with the most labels that contains the name. The payload is
   whatever the application attaches to a zone, for example which account holds it.

The value is then added with `add_txt_value(&zone, &effective, &value, None)` at the client of that
account and removed with `remove_txt_value` after validation.

### Timeouts and cancellation

Every network call has a timeout (`ContextOptions::connect_timeout` and `request_timeout`), and only
idempotent requests are retried, a bounded number of times. A call as a whole has no deadline unless
the application gives it one. The way to give it one is a `StopSignal`: a signal, an optional
deadline and an optional grace period, given to the calls of a client through the view `Stoppable`.
A stopped call ends at its next safe point (a wait, a request that only reads, the boundary between
two steps of the operation), never abandons a write in flight, finishes what it must not leave half
done (at nic.ru, an edit and the commit that publishes it), and returns `Error::Stopped`, whose
`maybe_applied()` says as for any error whether the call may have changed something.

```rust,no_run
use std::time::Duration;
use zonewright::{
    AddOutcome, DomainName, Error, ErrorKind, Provider, StopSignal, Stoppable, Txt,
};

async fn add_within_budget(
    client: &impl Provider,
    shutdown: &StopSignal,
    zone: &DomainName,
    name: &DomainName,
    value: &Txt,
) -> Result<Option<AddOutcome>, Error> {
    // At most two minutes for this job, and once stopped at most 20 s more to settle what the
    // call staged. `shutdown.stop()`, called by the service's stop handler, stops it too.
    let job = shutdown
        .within(Duration::from_secs(120))
        .with_grace(Duration::from_secs(20));
    match Stoppable::new(client, job).add_txt_value(zone, name, value, None).await {
        Ok(outcome) => Ok(Some(outcome)),
        // Not done: the journal keeps the job, and it is repeated later. A repeat converges.
        Err(e) if e.kind() == ErrorKind::Stopped => Ok(None),
        Err(e) => Err(e),
    }
}
```

How long a stop can take: `Provider::time_bound(operation, grace)` says it for any client, before
the call and without naming the provider. `after_stop` is the time from the stop to the call's
return; `under_deadline(budget)` bounds a whole call under a deadline. The figures follow from the
crate's own algorithm and the application's settings (`request_timeout`, `connect_timeout` for RFC
2136, the client's pacing interval, `ContextOptions::max_concurrent_calls`, the grace period), never
from how fast the provider answers. The application must poll the call and any other admitted call
ahead of it at an uninterruptible wait when woken. A bound that does not follow from the settings is
`Bound::Unbounded` with the reason. For example, two nic.ru clients on one context can wait for the
same zone lock even with a per-client cap of one.

```rust,no_run
use std::time::Duration;
use zonewright::{Bound, Operation, Provider};

fn stop_budget(client: &impl Provider) -> Option<Duration> {
    // How long can `add_txt_value` take after I signal a stop, with a grace period of 20 s?
    match client
        .time_bound(Operation::AddTxtValue, Some(Duration::from_secs(20)))
        .after_stop
    {
        Bound::Within(bound) => Some(bound),
        // For example `Unbounded::NoConcurrencyCap`: set `max_concurrent_calls`.
        _ => None,
    }
}
```

For an operation whose settling work honors the grace period, a signal that fires a time `D` after
the call starts bounds the return by `D + g + T`, where `g` is the grace period and `T` the longest
single attempt of a request (`request_timeout`; `connect_timeout + request_timeout` for RFC 2136).
The queue of the cap, lock queues, pacing, waits for a token (another call's exchange included),
retries and polling are cut by the stop. One thing runs past the grace period: a CNAME or DNAME
replaced by a delete and a create whose delete has started sends its create, so that the name never
loses its record. Without a grace period, `g` is replaced by what the call is still settling: the
attempt in flight at most providers; a CNAME or DNAME replaced by a delete and a create; the closing
zone refresh at OVHcloud; the subdomain and the record at Timeweb Cloud; and at nic.ru the commit or
rollback in progress, which at the default settings can take minutes. A nic.ru singleton replacement
can remove multiple records before creating the replacement. Its `set_rrset` after-stop bound is
`Unbounded::StepsNotCounted`, even with grace. Its `delete_rrset` needs grace for a finite
after-stop bound.

To bound a service's shutdown, keep one `StopSignal` for the process, give each job a handle made
from it with `within` (the job's budget) and `with_grace`, and call `stop()` from the stop handler.
For a stop timeout `S`, choose `T` and `g` so that `g + T` stays below `S` with room to spare:

| Stop timeout `S` | `request_timeout` `T` | Grace `g` | A stopped call returns within |
| ---------------- | --------------------- | --------- | ----------------------------- |
| 30 s             | 10 s                  | 15 s      | 25 s                          |
| 60 s             | 10 s                  | 40 s      | 50 s                          |
| 90 s             | 20 s                  | 60 s      | 80 s                          |

The last column applies to operations that honor the grace period and counts the call's own
requests. A request the stop does not cut (the create of a CNAME or DNAME replacement past the grace
period, and any settling without a grace period) also waits, uncut, at the client's request pacing
and for its tokens behind the client's other calls. The clients that pace are reg.ru (3 s between
requests by default), Beget, Porkbun, nic.ru, EdgeCenter, Timeweb Cloud and deSEC's writes. Only a
cap on the calls of one client bounds those waits: with `ContextOptions::max_concurrent_calls` set
to `N`, each such attempt waits at most `N × I` at the pacing (`I` the interval), and `time_bound`
counts it; without a cap (the default) it says `Unbounded::NoConcurrencyCap` for an operation that
can run such a section at such a client. A call beyond the cap waits in its client's queue, in
order, sending nothing; a stop ends that wait at once.

How large `g` must be for nic.ru to finish its settling comes from the table in design section 3.7:
a commit or rollback that has just started takes up to `2G + 7N + 1.2 s` (`G` a listing of three
attempts, `N` a request sent once): 141.5 s with `T` = 10 s, pacing 500 ms and a valid token, and
401.5 s at the defaults. A shorter grace period is still safe: what it cuts is left staged and
reported (`unsettled`, below), not lost. At OVHcloud a grace period can cut the closing zone
refresh, which `unsettled` reports too (the client's next operation in the zone refreshes); at
Timeweb Cloud it can leave a new subdomain without the record it was added for, which a repeat
creates. The other clients have nothing to settle. Every client but nic.ru is cancel-safe, and a
timeout around the call works there as well.

Dropping the future of a call is the other way to end it. It is safe where
`Capabilities::cancel_safe` is true, which it is for every provider but one. After a dropped write,
and after a failed one whose error says so (`Error::maybe_applied()`), the outcome at the provider
is unknown, and repeating the same call converges on the same state: a repeated `add_txt_value`
answers `AlreadyPresent` (`Accepted` at acme-dns, whose records cannot be read), a repeated
`remove_txt_value` `NotPresent`, a repeated `set_rrset` `Unchanged`. The provider whose
`cancel_safe` is false is nic.ru. nic.ru stages changes and publishes them with a commit, and a zone
left with staged changes by a write that was dropped part-way, or by a process that stopped during a
write, is refused by later operations until the staged changes are committed or rolled back. An
application that serves nic.ru stops its calls with a `StopSignal` instead of dropping them. `check`
and `list_zones` may be dropped at any provider (`Capabilities::check_and_list_zones_cancel_safe`).

A stopped nic.ru call that had staged edits rolls them back before it returns (a record-level call)
or has already committed them (a TXT value operation, which commits each edit). When a grace period
cut that settling short, or the settling failed, the `Error::Stopped` has its field `unsettled` set:
the zone holds staged changes of the call. `maybe_applied` false after a rolled back record-level
call means that the published zone, read again after the rollback, is the one the call started from;
when another writer committed in between it is true. They are resolved like the staged changes a
stopped process leaves, below; in the same process the next operation in the zone refuses it
(`Rejection::OwnStagedChangesUnknown`) until then.

A process that is stopped during a nic.ru write loses the record that the staged changes are its
own; after the restart they look like another writer's (`Error::rejection()` is
`Some(Rejection::ForeignStagedChanges)`). An application that writes its intent to a journal before
each write (the zone, and the value it adds or removes) recovers without a person, where
`Capabilities::staged_changes` is true:

1. At start, and before a write, `staged_state(zone)` says whether the zone holds staged changes and
   whether this `Context` holds a mark for it.
2. Staged changes, no mark, and an unfinished entry of the journal for the zone: the changes may be
   the application's. `settle_staged(zone, Resolution::CommitIf(&[...]))` with the change the entry
   names (`StagedChange::add_txt_value`, `remove_txt_value`, `set`, `delete`) publishes them only if
   they are exactly that change; otherwise it is `Error::Rejected` with
   `Rejection::StagedChangesNotAsExpected` and nothing changes. `Resolution::Rollback` discards them
   instead, and is always safe for what is published; the entry's write is then repeated.
   `Resolution::Commit` publishes whatever is staged, another writer's edits included.
3. Staged changes and no unfinished entry: they are someone else's; the application reports them and
   leaves them alone.

`settle_staged` sets no mark and can itself be dropped and repeated. The conditional commit compares
two reads with the commit after them: an edit another writer stages in between is published too.

The crate has no call that says whether a dropped write, or one whose error left the outcome open,
is still in flight at the provider: it keeps no state of a call that ended. The application waits
for the call instead of dropping it, or reads the rrset (`get_rrset`) and repeats the write.

The number of attempts of a request (three, for idempotent requests) is fixed, and the TLS
configuration is the crate's own; `ContextOptions` lists what can be adjusted, the cap on calls at a
time included.

### Futures and stack

An operation called through `AnyProvider` allocates once: the method builds the selected client's
future on the heap when it is first polled and awaits it there. The future of an `AnyProvider`
method is a few dozen bytes on a 64-bit target, whatever the provider and however many providers are
compiled in. A call through `Stoppable` allocates once in the same way. A client called directly
allocates nothing for this, except nic.ru, which boxes its work once per call; its futures hold
their work once and are a few KiB. No special stack is needed: an add and a remove of a TXT value
pass on a 512 KiB thread in a debug build, a quarter of the 2 MiB default of tokio's workers and of
the test harness. The futures are `Send`, and proving that inside an application's own futures stays
within the compiler's default `recursion_limit` for calls through `AnyProvider`, because the type of
an `AnyProvider` future ends at the box. A client called directly has a deep future type, and the
same limit bounds two things an application's future that awaits it needs: its layout, where going
past the limit is a hard error on stable compilers ("queries overflow the depth limit"), and the
proof that it is `Send`, where it is a warning of nightly compilers today. The reads and writes of
every client, called directly or through `Stoppable` and joined inside two `async fn` of the caller,
fit a limit of 96 on stable; an application that nests deeper and meets either limit calls through
`AnyProvider` there, or boxes the call at its own task boundary. Tests hold these numbers: future
sizes (at most 256 bytes through `AnyProvider`, 512 through `Stoppable`, at most 8 KiB for a
client), the 512 KiB stack, the layout of every client's calls under the default limit, and a `Send`
check that, built with a nightly compiler, also proves that the nesting fits the default recursion
limit.

## What the crate does not do

These are left to the application on purpose, and are not planned:

- **Desired state.** No "make the zone look like this file", no diff between desired and actual
  records, no dry run. The crate reads and writes rrsets; deciding which is the application's work.
- **Ownership markers.** The crate does not tag the records it wrote and does not track which
  records are whose. The TXT value operations never remove a value they were not asked to remove.
- **ACME.** No orders, no account keys, no challenge lifecycle, no CAA policy check before issuance.
  The crate adds and removes the TXT value and can watch it propagate.
- **Persistence and secrets at rest.** Nothing is written to disk. The application stores its
  provider accounts and encrypts their credentials.
- **Scheduling, audit and metrics.** The crate emits `tracing` events and nothing else.
- **Several providers at once.** No secondary-DNS fan-out and no cross-provider transaction; each
  client talks to one account.
- **Creating and deleting zones.** Zones are listed, never created or removed.
- **DNSSEC.** The inspector does not validate signatures, and nothing signs a zone. DS records are
  ordinary data to the crate: they are written and read as rrsets, and compared by value.
- **Provider-specific constructs that are not rrsets**, such as Route 53 alias and routing-policy
  record sets: they are reported when listed and never written.

## Testing an ACME application

The crate [`zonewright-mock`](https://crates.io/crates/zonewright-mock) has a stateful mock of every
provider's API and a mock DNS server. Together they stand in for both sides of a DNS-01 test: the
provider API the application writes to, and the DNS server the ACME server reads from.

```text
use zonewright_mock::dns::{DnsMock, Role};
use zonewright_mock::link::{LinkOptions, link};
use zonewright_mock::selectel_v2::{Seed, SelectelV2Mock};

let provider = SelectelV2Mock::start(Seed::standard()).await;
let dns = DnsMock::start(Role::Authoritative).await;
let link = link(&provider, &dns, LinkOptions::new());
// ACME server (for Pebble: -dnsserver) -> dns.addr()
// ... the application writes _acme-challenge TXT through provider.base_url() ...
link.settled().await;
```

`link::link` makes the `DnsMock` serve every zone and record the provider mock holds, and every
later change. `Link::settled` returns once what was written is being answered, so a test does not
sleep. `Link::hold` and `Link::release`, or `LinkOptions::delay`, model propagation that has not
happened yet; faults on the `DnsMock` (SERVFAIL for a name, answers without the AA flag) model a
broken name server. For a stand where the ACME server runs in another container, start the mocks
with `start_on`, for example on `0.0.0.0` with a fixed port, on an isolated test network only: a
mock is an open server with test credentials. The RFC 2136 mock answers queries itself, so an ACME
server can be pointed at it directly.

Every mock of `zonewright-mock` is behind a cargo feature named as the provider's feature here, the
DNS server and the link behind `dns`, and all of them are on by default. A test build that needs
only some turns the default off and names them
(`default-features = false, features = ["selectel_v2", "dns"]`), and the others are not compiled.

## TLS and crypto

HTTP clients use `reqwest` with `rustls` and `aws-lc-rs`. The crate builds its own TLS configuration
for its requests and never installs a process-wide crypto provider; if the application needs one for
its own TLS, the application installs it.

Server certificates are verified against the certificate authorities `ContextOptions` selects. By
default (`TrustRoots::Mozilla`) these are Mozilla's root certificates, compiled into the crate; the
operating system's trust store is not read. With the `platform-verifier` feature,
`TrustRoots::Platform` uses the operating system's trust store instead, as version 0.1 did.
`TrustRoots::None` trusts only the certificates the options add, for an application that must trust
a fixed set. `ContextOptions::russian_trusted_root` adds the Russian Trusted Root CA, which the
crate carries and which neither Mozilla's list nor a typical system store has; it is off by default,
because every additional authority can issue certificates for any provider's host. The crate does
not enforce that root's expiry date (2032-02-27); a later release replaces or removes it. The file
is the issuer's public trust anchor, included unmodified and not relicensed by its inclusion
(`dev/zonewright/roots/README.md` records its origin). DER-encoded certificates in
`ContextOptions::extra_root_certificates` are trusted in addition to all of these. With
`TrustRoots::Mozilla` and `TrustRoots::None` certificate revocation is not checked.

```rust
use zonewright::{Context, ContextOptions, TrustRoots};

fn main() -> Result<(), zonewright::Error> {
    let mut options = ContextOptions::default();
    options.trust_roots = TrustRoots::Mozilla; // the default
    options.russian_trusted_root = true;
    let _ctx = Context::new(options)?;
    Ok(())
}
```

Proxy environment variables are ignored; a proxy is used only when set in `ContextOptions::proxy`.
It may be an HTTP or HTTPS proxy (requests to HTTPS endpoints go through it in a `CONNECT` tunnel)
or, with the `socks` feature, a SOCKS5 proxy (`socks5://`, `socks5h://`; without the feature
`Context::new` refuses such a URL); the provider's certificate is verified as without it, and the
hosts listed in `HttpProxy::exclusions` are reached directly. With an `http://` or SOCKS5 proxy the
proxy credentials travel to the proxy unencrypted; the provider traffic stays inside TLS. A proxy
that refuses its credentials gives `Error::ProxyAuth`. `ring`, OpenSSL and `native-tls` are never
built: no feature of the crate enables them, and `cargo deny` bans them from the resolved dependency
graph. `Cargo.lock` still names `ring`, because `rustls-webpki` and `hickory-proto` declare it as an
optional dependency; nothing enables it. Building needs a C compiler (for `aws-lc-rs`) when an HTTP
provider or `rfc2136` is enabled.

## Secrets and logging

Tokens, keys and passwords are held in `secrecy` wrappers and are not printed by `Debug` or
`Display`. Credentials are passed in as `SecretString`. The text of an `Error` is redacted, and
provider responses that echo a credential do not reach error text. Redaction is by substring: a
credential echoed in a spelling the scrubber does not know (base64, a hash, a part of the value,
more than three layers of encoding) is not recognized (design section 5.5). Every credential value a
client holds, except private keys, which are never sent, is removed from error text wherever it
occurs, whatever its length, and so is the account login at Beget, reg.ru and nic.ru, the user name
at VK Cloud and Selectel v2 and the key ID at Cloud.ru, which travel next to the secret. A very
short value of such a field can therefore also remove matching fragments of unrelated text from an
error, or have the whole message withheld. The crate emits `tracing` events only (no `metrics` or
`prometheus`) and installs no subscriber.

Each provider operation (`check`, `list_zones`, `add_txt_value` and the others) emits one `DEBUG`
event with target `zonewright::operation` when it ends. The event names the provider, the operation,
the zone, the owner name and record type where there are any, the outcome (`ok`, the error kind, or
`canceled` when the application dropped the call before it completed), and the elapsed milliseconds.
Below that, the HTTP transport logs one `DEBUG` event per attempt (`zonewright::http`: the method,
the path without the query string, the status code and the duration) and the RFC 2136 client one per
DNS exchange (`zonewright::rfc2136`). Record values, TTLs, error text, credentials, and request and
response bodies and headers are never logged. A provider's own error code is not logged either; it
is on the error, as `Error::provider_code()`.

## MSRV and versioning

The minimum supported Rust version is 1.99, edition 2024. The crate follows
[Semantic Versioning](https://semver.org/spec/v2.0.0.html) as Cargo applies it: before 1.0 an
incompatible change to the public API raises the second number. The public API uses only `std::time`
for time, and its public enums and structs that will grow (provider IDs, error kinds, capabilities,
configuration) are `#[non_exhaustive]`, so adding a provider is not a breaking change.

## Development

Cargo commands run from `dev/`:

```bash
cd dev
cargo fmt --check
cargo clippy
cargo deny check
cargo test
RUSTDOCFLAGS="-D warnings" cargo hack doc --no-deps --each-feature
```

No CI configuration is part of the repository; the gates are run by hand, also with no features,
with each feature alone (`cargo hack test --each-feature`, with `check`, `clippy` and `doc`
likewise) and with all features. The default test run needs no network: clients are tested against
mocks with synthetic fixtures. Tests against a live API are `#[ignore]`d, read credentials from
environment variables, and are run only by the maintainer.

## License

Licensed under either of [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE) at your option.
