# Testing a provider against the live API

This is the one procedure by which a provider client is tested against the provider's real API and
judged "Verified" in [`PROVIDERS.md`](./PROVIDERS.md). Every provider is checked the same way.
"Must" is a requirement. Nothing is left out silently: what cannot be done for a provider ends as
NOT APPLICABLE or NOT COVERED (section 1), with its reason, in the test's output and in the
provider's row.

The live tests are `#[ignore]`; running them is always the maintainer's initiative (`AGENTS.md`,
"Tests"). Design references: section 12.5 (live tests) and the provider's items in section 13.4.

## 1. Words used here

- **Programmer** and **operator** are roles; one person may hold both. The programmer writes the
  client, the mock and the tests and needs no credentials. The operator, the person with the
  credentials, is the maintainer or someone the maintainer has given one provider's credentials:
  runs the live tests and probes, checks the zone, and never prints, copies or reports a credential.
- **Step**: a row of the checklist (section 8). **Item**: a numbered part of the assumptions test
  (section 6). **Phase**: a group of writes a test's documentation names (an item, or "the adds").
- **NOT APPLICABLE**: a step, item or check cannot exist at this provider, by the nature of its API
  or of the client: the TTL cannot be set, the listing has no pages, a type is not a DNS type
  (ALIAS, ANAME), an NS rrset below the zone is a delegation.
- **NOT COVERED**: it applies, but the account cannot show it: a plan, a state of the account, an
  error that cannot be triggered, a limit not reached.
- A test that meets either prints `live: <test>: NOT APPLICABLE: <what>: <reason>` (or
  `NOT COVERED`), and its documentation lists it. A reason is one clause: a fact about the provider,
  the account or the client, or a decision of the maintainer named with the fact behind it.
- **Observation**: a check that prints what it met and cannot fail the test.
- **Series**: the five live tests (section 4), each passing once, on one commit (step 11).

## 2. Who does what

### 2.1 What a provider's programmer delivers

Before the operator's first write, committed, with the gates green (`AGENTS.md`, "Gates"):

1. **The five live tests** of section 4, with those names, in `dev/zonewright/tests/<id>.rs`.
2. **The mock-backed twin.** The items of `live_<id>_assumptions` are one function that takes the
   clients, the request record (the live record or the mock's request log) and a switch that turns
   the name-server questions off. The test `<id>_assumptions_steps_hold_against_the_mock` runs that
   same function against the mock in the default test run and checks that every item holds and
   nothing is left under the labels, so that a malformed input, a missing type or a wrong refusal
   fails without a live run.
3. **The documentation of each live test**: what it writes; its requests; its name-server waits; its
   expected duration, from the last run (with the date) or marked as an estimate; what it leaves
   behind by design; its NOT APPLICABLE and NOT COVERED lists.
4. **The unobserved assumptions**: the hits of
   `grep -rniE 'assum|not (been )?observed|not seen|not tried|infer|unverified|not verified' dev/zonewright/src/providers/<id>/`
   (Gcore and EdgeCenter: also `gcore_shared/`). A hit that states an assumption becomes a check of
   the assumptions test or a NOT COVERED line of its documentation; a hit that states an observation
   needs nothing.
5. **The mock** behaving as the API was observed to behave, and a mock-backed test pinning each
   observation (section 9.2), with the observation comments in the client.
6. **Metadata that matches the client**: `default_propagation_timeout`; capabilities that offer only
   what the API has (no SOA where the API lists none); where the provider's rate limit is within the
   client's reach (section 7, rule 5), a pacing setting `min_request_interval_ms` with an observed
   default. Pacing lives in the client: a test never sleeps to stay under a limit.
7. **The texts**: the draft row (section 11), the `CHANGELOG.md` entry, the provider's design items.

### 2.2 What the person with the credentials does

1. Meets the prerequisites (section 3); checks the delegation before every series.
2. Runs each test with the runner, one per process, and keeps every log; runs the probes P1 to P6.
3. Checks the zone: the count before and after, the leftovers.
4. Gives the programmer each failing step's output and each probe's result, with the zone name,
   account identifiers and addresses replaced (safety rule 6).
5. Fills the provider's record (section 13). Only the maintainer promotes a provider.

## 3. Prerequisites and the runner

- **An account** that may create and delete records. The smallest plan is enough; the plan is
  recorded, because plans change limits (a minimum TTL, a rate limit).
- **A zone delegated to the provider.** The name-server lines of a log name the servers the
  inspector found; they must be the provider's. Delegation can change between runs and is checked
  before every series, the way the tests learn it: by the inspector's default discovery, which asks
  public resolvers (a probe script does the same, not the host's resolver). A zone whose delegation
  changed within the last hour is not ready: a resolver may hold the previous delegation for its TTL
  (seen: a test asked the previous provider's servers and failed, and a probe through the local
  resolver did the same). A zone that is not delegated allows only `read_only` and `probes`, which
  ask no name server, and the provider cannot be promoted. The zone holds no record that matters.
- **A token with the narrowest scope** that lets the client work: one zone where the provider can
  restrict it, DNS permissions only. A scope beyond that (an account read for the connection check)
  is stated in the provider's Notes.
- **A private file of mode 600 outside the repository** with the variables below. It is never
  committed, pasted into a report or opened by an agent.
- **A log directory outside the repository**: one file per run, named by date, provider and test.
- **A build with the provider's feature and `inspector`**. Without the inspector the name-server
  checks print `SKIPPED` and the run does not count.

| Variable                                 | Meaning                                                             |
| ---------------------------------------- | ------------------------------------------------------------------- |
| `ZONEWRIGHT_LIVE_<ID>_SETTINGS`          | The settings JSON of the client.                                    |
| `ZONEWRIGHT_LIVE_<ID>_CREDENTIALS`       | The credentials JSON.                                               |
| `ZONEWRIGHT_LIVE_<ID>_ZONE`              | The zone the tests may write to.                                    |
| `ZONEWRIGHT_LIVE_<ID>_PREFIX`            | One DNS label that begins with `zw`: the start of generated labels. |
| `ZONEWRIGHT_LIVE_<ID>_APEX_ZONE`         | The throwaway zone of the apex test (section 14), never delegated.  |
| `ZONEWRIGHT_LIVE_<ID>_APEX_SERVERS`      | The probe P7's script only: the servers assigned to that zone.      |
| `ZONEWRIGHT_LIVE_DNS`                    | `off` skips the name-server checks (never in a series).             |
| `ZONEWRIGHT_LIVE_DNS_TIMEOUT_SECS`       | Overrides the wait for the name servers for one run (section 5).    |
| `ZONEWRIGHT_LIVE_DESEC_SCOPED_*` (deSEC) | The second, restricted token of the deSEC assumptions test.         |

`<ID>` is the provider ID in upper case (`ZONEWRIGHT_LIVE_SELECTEL_V2_ZONE`).

The runner, a shell script kept outside the repository, does exactly this: exports the variables
from the private file; writes a header with the date, the provider, the test, the commit
(`git rev-parse HEAD`) and whether `dev/` is clean (`git status --porcelain -- dev/` prints
nothing); runs one test by its exact name from `dev/`
(`cargo test --features <feature>,inspector --test <file> -- --ignored --exact --nocapture <name>`);
sends standard output and standard error to the log; ends the log with the exit status and the date.
One test per process matters: the helpers install a global `tracing` subscriber. The final series of
a provider runs from a clean checkout of the release commit that nobody edits (a separate
`git worktree` of it), so that work continuing in the main tree cannot make the series dirty. The
first line of each log names the commit and says the tree is clean: the runner exports
`ZONEWRIGHT_LIVE_COMMIT` and `ZONEWRIGHT_LIVE_TREE` (`clean` or `modified`), and
`common::live::log()` prints them first as `live: run: commit <commit> tree <tree>`.

## 4. The five live tests

| Test                          | Does                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `live_<id>_read_only`         | `common::live::read_only`: the check with the zone, the zone listing, the record listing, counts by type, skipped records, the SOA fields and TTL `get_soa` reads where offered, requests. Writes nothing. Its mock twin `<id>_read_only_holds_against_the_mock` (`common::live::read_only_at`) runs the same steps where `get_soa` is offered at a verified provider. |
| `live_<id>_add_and_remove`    | Two TXT values at one generated name: `add_txt_value` (`Created`, `Appended`, `AlreadyPresent`), `remove_txt_value` (`Removed`, `NotPresent`, `RrsetDeleted`).                                                                                                                                                                                                         |
| `live_<id>_record_round_trip` | At one generated name: create, read, list, replace (one member kept, one lost), an unchanged repeat with no write, a change of the TTL alone, delete with `Matches`.                                                                                                                                                                                                   |
| `live_<id>_probes`            | `common::live::probes`: a zone the account does not hold (check and read), AAAA and NS written and read back, the smallest and the largest TTL the client accepts.                                                                                                                                                                                                     |
| `live_<id>_assumptions`       | Section 6: every writable type, every assumption of the client.                                                                                                                                                                                                                                                                                                        |

A series runs them in this order. Gcore and EdgeCenter may share test code
(`tests/common/gcore_shared.rs`); the names stay per provider.

Rules for all five:

1. **Names.** Every name a test writes is a generated label or below it: `<prefix>-<16 hex digits>`,
   `zw-live-<16 hex digits>` or `_zw-live-<16 hex digits>`. Nothing is written at the zone apex; the
   zone appears only as a target inside a value. The apex test of section 14 is the one test that
   writes at an apex, under its own rules.
2. **Start.** `common::live::log()` (directly or through `common::live::client`) before the first
   request; `common::live::announce` with every name before the first write.
3. **Body and cleanup.** The body runs as a task (`tokio::spawn`); the cleanup runs whether it
   returned or panicked; then `common::live::report_cleanup`; only then is the failure raised again.
4. **The cleanup list** holds exactly the (name, type) pairs the test may have written, built by the
   code that builds what it writes, and no pair the client refuses to write or delete: a refusal's
   input is never in it. (If a defect writes one, the refusal check fails and names it; the operator
   removes it by hand.) The cleanup deletes by name and type, or removes the values the test added.
5. **After a rate refusal** a test sends nothing more, not even the cleanup, and prints the
   announced names for removal once the refusal has ended.
6. **Unknown outcomes.** Every write goes through `common::live::settle` (or `settle_set`,
   `settle_delete`, `settle_value`): an error with `maybe_applied` is settled by a read of the set,
   printed as a `NOTE`, and the write is repeated once only when the read shows it was not applied.
7. **Name servers.** Every test that writes asks them as section 5 says, except `live_<id>_probes`:
   it is about what the API accepts, and what it writes is asked at the name servers by the
   assumptions test.
8. **Not applicable parts** are printed (section 1). A client without record-level writes runs what
   applies of `record_round_trip` and `assumptions` and passes. Where the TTL cannot be set, the
   round trip's TTL change must be refused before any request.

## 5. Name-server checks

A write counts as done only when the zone's authoritative name servers serve it: `common::live::dns`
(or a test's helper for several sets in one wait) asks every server the inspector finds until each
answers as expected, prints each one's time, and fails with each one's last answer.

1. **Exact sets.** Each set is asked with `Dns::Exact(<all its records>)`, a removed set with
   `Dns::Exact(vec![])`. `Dns::Present` and `Dns::Absent` only where others share the set (a TXT
   value next to other writers' values, records the provider adds itself), with the reason printed.
   Records are compared, not the TTL.
2. **When.** After each phase, for the final state of every set the phase wrote, changed or removed.
   A state the same phase replaces need not be asked.
3. **Batching.** A provider whose `default_propagation_timeout` is above five minutes must ask the
   sets of one phase in one wait (the inspector takes up to 32 expectations per wait by default);
   any provider may. After a batched wait fails, the log must tell "still served" from "the servers
   disagree in each round": the test prints each server's result for the last round.
4. **Not asked, with a printed NOT APPLICABLE line**: an NS rrset below the zone (a delegation is
   answered with a referral; it is read through the API only) and a type that is not a DNS type. No
   other set is skipped.
5. **The zone's own NS rrset** is an observation, never a failing wait: one round of questions,
   printing the set the API lists and each server's answer. They can differ (seen at one provider).
6. **The wait** is the provider's `default_propagation_timeout`, or five minutes when it states
   none. Step 13 compares the largest time seen with it.
7. **Never ask for a name before it is written**, except in the experiment (section 6, item 11).
   Name servers cache a negative answer (1800 s at one provider), which can hide a create that long.
8. **Sets that will change get the smallest TTL** the client accepts: a changed or deleted set can
   be served from cache for the TTL it had.
9. **After a failed write or delete** the state it would have made is not waited for: the check is
   FAILED and the questions about that set are printed as `NOT ASKED`. (Three such waits once cost
   an hour.)
10. **After two failed waits in one test** every remaining question of it is printed as `NOT ASKED`:
    each failed wait lasts the whole timeout.

11. **SERVFAIL.** Where a provider's name servers answer SERVFAIL to a share of the questions, a
    test may set the inspector's `servfail_retries` for its own waits. The check stays the exact set
    at every server in one round.

## 6. The assumptions test

`live_<id>_assumptions` is one run that shows everything, under one generated label
`<prefix>-<16 hex digits>` (the experiment under a second one). It prints every item as
`live: assumptions: <what> ...`, records a check that does not hold as
`live: assumptions: FAILED: <what>` and goes on, and fails at its end with the list. Its items are
the function its twin runs (section 2.1, item 2). Two clients "at once" together keep the client's
pace, so the account sees one client's rate.

It must contain:

1. **The zone itself, read only.** SOA and NS through `get_rrset`; where the API lists no SOA, the
   client offers none and the item prints that. The zone's NS rrset at the name servers, as an
   observation (section 5, item 5).
2. **One set or more of every type the capabilities call writable**, created with `Expect::Absent`,
   read back equal and canonical with `get_rrset` (a set written without a TTL: equal records, and
   the TTL the client documents for that case), and `Unchanged` with no write request when set
   again. Across the test, at least:
   - names: the label itself, a name below it, a wildcard below it, `_svc._tcp` below it;
   - two members in a set of every type that takes several;
   - for every writable type with a host name in its value (CNAME, DNAME, MX, NS, PTR, SRV, ALIAS,
     ANAME, the targets of HTTPS and SVCB): a target outside the zone, one inside it (a name given
     an address first) and the zone itself;
   - CAA, where written: tags `issue`, `issuewild` and `iodef`, flags 0 and 128;
   - TXT: every class the client writes after P1 (plain; spaces and `;` inside; a double quote
     inside; wrapped in double quotes; a backslash; text outside ASCII; exactly 255 octets; more
     than 255). The classes it refuses belong to item 7;
   - TTL: the smallest accepted on every set that will change; one set without a TTL; one with the
     provider's default where the client offers it. Where the TTL cannot be set, every set asks for
     the provider's default or for none.
3. **`list_rrsets`** holds every set under the same name and type with the same records, and nothing
   else under the label. The TTL is compared only for sets written with an explicit number. What it
   skipped and its requests are printed. A set the provider's listing cannot show by a stated rule
   is NOT APPLICABLE, with the rule.
4. **The name servers** serve exactly each set (section 5), the wildcard asked by its own name.
5. **Replacements that keep the TTL**, read back, then asked at the name servers: a set that keeps
   one member and loses one; a target change; a priority-only change (MX); a port-only change (SRV);
   one TXT value changed. One for a type the client does not write is NOT APPLICABLE.
6. **A change of the TTL alone** on one set of every writable type: it reads back with the new TTL
   and every value and field as before, and its records are asked at the name servers. Where
   offered, also from the provider's default to a number and back. Where the TTL cannot be set: NOT
   APPLICABLE, and the refusal is in item 7.
7. **Refusals before any write.** One input for each rule by which the client refuses what a caller
   could send (a name outside the zone; a TTL below and above the bounds; each TXT class it refuses;
   each value rule, such as a null MX or a CAA value with parameters; a type it reads but does not
   write), through `set_rrset` and `add_txt_value` where both apply. Passed when the error is
   `InvalidInput`, `UnsupportedRecordType` or, for a name outside the zone, `NameOutsideZone`
   (`ErrorKind` in `error.rs`), and the request log shows no write since the item began (reads are
   allowed). A refusal is never NOT COVERED; only the API's answer to an input the client never
   sends is.
8. **TXT value operations** on the TXT set the record level wrote (a value joins and leaves; the
   others stay), and two clients of different contexts adding one value at one name at once, with
   what each was answered and how many copies a read finds.
9. **Deletes.** The TXT set by two clients of different contexts at once (one may be answered "not
   found", which its read confirms); every other set by one client with `Expect::Matches`; a read at
   once afterwards finds nothing; then one wait for the absence of every set whose delete succeeded.
10. **Every unobserved assumption** (section 2.1, item 4) as a check, or as a NOT COVERED line of
    the documentation.
11. **The experiment**, an observation: `asked-first` A under the second label is asked for before
    it exists; it and a wildcard next to it are created and observed, for up to the propagation
    timeout, during the wait of item 9, so that it adds no wait of its own; each server's time is
    printed; both are deleted and their removal is not waited for.
12. **TXT strings kept**, where `Capabilities::txt_boundaries` is `Kept`: under the label, a TXT set
    of the kept reading (`RrSet::new_txt_kept`) with records of several strings in each form the
    client writes (`"a" "b"`, a string of 255 octets followed by another, the forms P1 saw taken),
    read back with `get_rrset_with(.., TxtBoundaries::Kept)` string for string, `Unchanged` when set
    again, listed with `list_rrsets_with`, and asked at the name servers with an expectation of the
    kept reading (`Expectation::with_txt_boundaries`); a change of the TTL alone in the joined
    reading keeps every record's strings; a change of the cuts alone is a write. The step is
    `common::live::kept_txt` at `txt-kept` below the label, with the records of
    `common::live::kept_txt_forms` (a DNS-SD attribute list of two strings, three one-octet strings,
    and a string of 255 octets followed by another; at nic.ru, whose client writes only one string
    of at most 254 octets or two of at most 19 octets joined by `" "` (decision 149 (8)), a DNS-SD
    attribute list of two strings within that bound and one string of 254 octets). Where the kept
    reading is not offered: NOT APPLICABLE.

**Staged changes.** Where the API stages changes and commits a whole zone (nic.ru), the test also
covers a commit the provider refuses and the rollback after it; it refuses to start when the zone
shows staged changes and checks at its end that there are none. After a killed run they are
discarded by hand (the provider's panel, or the API's rollback). What the client never does (a
commit or rollback without staged changes, the listing while changes are staged) is observed by a
probe.

## 7. Standard probes

Probes are plain requests made outside the client, for what the client cannot show: a request it
never sends, or a body it never logs (hard rule 1). They are made by a script kept outside the
repository that reads the credentials from the private file and never prints them.

| Probe | Question                  | What is done                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Recorded                                                                                                                                                                                    | NOT APPLICABLE when                                                                                 |
| ----- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| P1    | Which TXT forms are taken | One record per form, read through the API, asked at every name server: plain; a space inside; two spaces in a row; a space at the start; at the end; `;`; a double quote inside; a quote at one end only; wrapped in double quotes; a backslash; `\DDD`; text outside ASCII; a tab; exactly 255 octets; 256; several strings; empty. For the kept reading also: `"a" "" "b"`; `"" "x"`; `"a""b"`; `"<255>"` alone; `"<255>" "<255>" "x"`; `"<254>" "<46>"` of UTF-8; one string of 510; `"ab"` and `"a" "b"` in one set. | Per form: accepted or refused (status, error text); stored, listed and served (octets, strings). Where the API takes a quoted and an unquoted form, both.                                   | Never.                                                                                              |
| P2    | Literal forms             | For every writable type with a host name in its value: a target inside the zone, outside it and the zone itself; a record at a wildcard and one two labels below the generated label; the raw listing read.                                                                                                                                                                                                                                                                                                              | Owner names (relative, absolute, trailing dot, `@`); host names in values; letter case; order of values; the TTL of a record written without one.                                           | Never.                                                                                              |
| P3    | TTL bounds                | One A record each with: no TTL, 0, 1, one below the minimum, the minimum, the maximum, one above it (the documented bounds, else the client's; with none documented, also 2147483647 and 2147483648). The name servers asked for the smallest accepted.                                                                                                                                                                                                                                                                  | Per value: stored as sent, raised, lowered or refused (status, text); the TTL served for the smallest.                                                                                      | The TTL cannot be set: record the TTL the name servers serve.                                       |
| P4    | An unknown zone           | `live_<id>_probes` gives the statuses. By plain request: the error code of the read, where the client's mapping reads the body; the old identifier of a zone created and deleted for the purpose, where the client caches zone identifiers.                                                                                                                                                                                                                                                                              | Status and error code; whether the client maps each to `ZoneNotFound`.                                                                                                                      | Per part: the mapping reads the status only; zones are addressed by name or cannot be created free. |
| P5    | Paging                    | Page size up to 200: page size + 5 records at generated names, then `live_<id>_read_only` (its listing line must count each record once). Larger: the smallest page size the API takes, over at least five records, by plain requests; the client's listing of several pages is NOT COVERED.                                                                                                                                                                                                                             | Page size, records, listing requests, each record once, the last page.                                                                                                                      | The listing has no pages (one answer): record the size bound of one answer where known.             |
| P6    | The rate limit            | Reads only, at the fastest read endpoint the client uses. Burst: back to back, to the first refusal or 300 requests (or the maintainer's cap for the provider). Sustained: after the burst (and its stated wait), at the client's default pace (1 per second without pacing), 100 requests or to the first refusal.                                                                                                                                                                                                      | Per part: requests, elapsed time, mean latency; the refusal's status, headers (`Retry-After`, `ratelimit-*`) and first line of the body; one read after the stated wait (15 min when none). | Never; a part without a refusal is NOT COVERED ("no refusal within N requests at R per second").    |

Rules for the probes:

1. **Names and cleanup.** A probe writes only under a generated label (section 4, rule 1), never at
   an apex, and deletes what it wrote by identifier or by name and type. It never touches a record
   it did not create.
2. **TTL.** Every probe write but the ladder of P3 uses a TTL the account's plan accepts. A probe
   refused for its TTL observed nothing about its subject and is repeated with an accepted TTL.
3. **Name servers.** A probe asks every authoritative server repeatedly until each answers as
   expected or the propagation timeout has passed, as `common::live::dns` does. One early question
   is no observation (an empty answer three seconds after a write was once recorded as a result).
4. **P1 before the assumptions test is final**: it decides which TXT classes the client writes. The
   client writes everything the API was seen to take and refuses before any request what the API
   refuses or what was not observed. `Capabilities::txt_plain_only` is true only when the client
   writes plain values alone.
5. **P6 before the series** (step 10), so that the pacing it calls for is in the series' commit.
   After a refusal the series starts only after the wait the provider stated or, where none is
   stated, after the wait of the table above (15 minutes); the wait is not polled. A slow endpoint
   hides a limit: a burst that ended without a refusal because each request took long makes the
   limit NOT COVERED, not absent. A refusal can come as an unexpected status with an HTML body from
   a proxy: the record says so, and the mock gets the same answer so that a mock-backed test pins
   how the client classifies it. When the burst was refused within the requests one run of the
   assumptions test sends, the client needs pacing (section 2.1, item 6), with the sustained rate as
   its default.
6. **Repeated only when the code it exercises changed**, or the provider announces a change, or the
   client starts to send what the probe did not cover. Never because of the order in which it ran.
7. **Records** hold no account identifier; raw output stays in the log directory.

## 8. Procedure and checklist

Steps 5 to 9 repeat until none fails. The count of step 3 is taken once, before the first write; a
probe is repeated only as section 7, rule 6 allows; a run on the series' commit counts for step 11
whenever it ran.

| Step | Who        | What is done                                                                                              | Passed when                                                                                                                                                      | Recorded, and where                                                                        | NOT APPLICABLE when                                            |
| ---- | ---------- | --------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | -------------------------------------------------------------- |
| 1    | Programmer | The deliverables of section 2.1, items 1 to 6.                                                            | Committed; the gates green, the twin included.                                                                                                                   | The commit, in the record.                                                                 | Never.                                                         |
| 2    | Operator   | The prerequisites (section 3).                                                                            | The zone is delegated to the provider's servers; the variables are set; the runner writes its header.                                                            | Plan, token scope, number of name servers, in the record.                                  | Never.                                                         |
| 3    | Operator   | `live_<id>_read_only`.                                                                                    | Exit 0; credentials verified; the zone found; counts printed.                                                                                                    | Its line "N rrsets (M records)" as the count before; the types met; skipped records.       | No record listing: the count is taken in the provider's panel. |
| 4    | Operator   | Probes P1 to P5 (section 7).                                                                              | Each probe's "Recorded" column is filled.                                                                                                                        | The record; the observations handed to the programmer.                                     | Per probe, section 7.                                          |
| 5    | Operator   | `live_<id>_add_and_remove`.                                                                               | Exit 0; the six outcomes; exact at every server after the adds and after the removals.                                                                           | The log; the times per server.                                                             | Never.                                                         |
| 6    | Operator   | `live_<id>_record_round_trip`.                                                                            | Exit 0; exact at every server after the create, after the replacement and the TTL change, after the delete.                                                      | The log; the times.                                                                        | Its parts, section 4, rule 8.                                  |
| 7    | Operator   | `live_<id>_probes`.                                                                                       | Exit 0; the missing zone not found; AAAA and NS read back equal; each TTL bound stored, or refused as `InvalidInput` or `Rejected`.                              | The statuses; the TTL results.                                                             | The parts the client cannot write: printed by the test.        |
| 8    | Operator   | `live_<id>_assumptions`.                                                                                  | Exit 0: no `FAILED` line; the cleanup removed everything.                                                                                                        | The log; requests; waits.                                                                  | Its parts, section 6.                                          |
| 9    | Both       | Every failing step decided (section 9) and fixed; the twin and the gates first; the reruns of section 12. | The failing step passes.                                                                                                                                         | Per failing step, the answer (environment, test, mock, client or standard), in the record. | No step failed.                                                |
| 10   | Operator   | P6 (section 7).                                                                                           | Both parts recorded; the pacing decided (section 7, rule 5).                                                                                                     | The record; the pacing default with its observation comment.                               | Never.                                                         |
| 11   | Operator   | The series: the five tests on one commit with a clean `dev/`, in the order of section 4.                  | Five exit 0; every log header names that commit and a clean tree.                                                                                                | The commit, the dates, the five log names, the largest wait per test.                      | Never.                                                         |
| 12   | Operator   | Leftovers and the count after.                                                                            | The count equals the count before; every log of the series reports the cleanup complete, or what it left was removed by hand; hidden names read (safety rule 3). | Both counts; the names read.                                                               | Never.                                                         |
| 13   | Programmer | The largest wait of the series against `default_propagation_timeout`.                                     | The largest is at most half the default; otherwise the default is raised to at least twice the largest, in whole minutes, with an observation comment.           | Largest time and default, in the record and the row's Notes.                               | Never.                                                         |
| 14   | Programmer | The provider's items in section 13.4; the row (section 11); `CHANGELOG.md`.                               | Each item answered by an observation or a NOT COVERED line; the row has the fixed shape.                                                                         | The design items; the draft row.                                                           | The provider has no open item.                                 |
| 15   | Maintainer | The decision; the `verified` flag and the row in one commit.                                              | The maintainer promotes.                                                                                                                                         | The promotion commit, in the record.                                                       | Never.                                                         |

**The release rule.** Before a release the final series (step 11, all five tests, on the release
commit, a clean, committed tree) runs for exactly those verified providers whose behavior could have
changed since the commit of their last recorded final series. The diff decides:
`git diff --stat <that commit>..<release commit> -- dev/`. A change is classified by the path it
touches:

- (a) One provider: `dev/zonewright/src/providers/<id>/`, `dev/mock/src/<id>.rs`, or that provider's
  metadata values. A change to `dev/zonewright/tests/<id>.rs` alone reruns the changed tests, not
  the series, unless it changes what the series checks.
- (b) A group: code shared by several clients concerns every verified provider that uses it. Today:
  `providers/gcore_shared/`, `dev/mock/src/gcore_shared.rs` and `tests/common/gcore_shared.rs`
  (Gcore and EdgeCenter); `providers/stored.rs` (every client); `crypto/` (`sigv4` Route 53;
  `rs256`, `ps256` Google Cloud and Yandex Cloud; `hmac` OVH and RFC 2136). A new shared module is
  placed by grepping who imports it.
- (c) All providers: `http/` (transport, retry, TLS, `roots`), `context.rs`, `record/`, `rrsets.rs`,
  `name.rs`, `values.rs`, `operation.rs`, `locks.rs`, `scoped.rs`, `applied.rs`, `id.rs`,
  `provider.rs`, `redact.rs` and `redact/`, `error.rs` when a classification changes, `meta.rs` when
  a type or the meaning of a capability changes (a single provider's values are class (a)), a
  `Cargo.lock` change of `reqwest`, `rustls`, `hyper`, `serde_json` or `tokio`, and
  `dev/zonewright/tests/common/live.rs`.
- (d) No reason for a series: documentation and comments only; `inspector/` (it has its own tests),
  except a change to the waiting logic the name-server checks rely on, which reruns the series of
  one fast provider as a check of the helper, and says so; `dns01.rs` (pure DNS-01 helpers that no
  provider client calls); `todo/`; other providers' files; the mock of another provider.

A provider nothing touched keeps its row with the commit of its last series: the commit named in a
row is the record of when that provider's series last ran, and a release that runs no series for a
provider leaves its row unchanged. The release waits for the series it requires.

**During work.** After a change to a verified client, or to the provider's test code, only the tests
and probes that exercise the changed code run again (section 12); a change does not call for a new
series by itself. A series may span a change of the timeout alone: the runs before it stay valid.

## 9. Deciding what a failing step means

### 9.1 The order of the questions

A first run finds what no document shows: a target equal to the zone that the provider refuses, an
`_svc._proto` name whose labels it restricts, a type it will not commit without another record. A
failing step is a question, not a verdict. Ask in this order and stop at the first yes; a change of
the client always begins with the mock (questions 3 and 4 together):

1. **The environment?** The delegation changed (the servers in the log are not the provider's), the
   token, the account's state, a rate refusal, an unreachable server. Fix it and run the test again;
   no code changes. A failure is the environment when the log shows the request, the status, that
   the client reported it correctly (a single gateway error on one request out of hundreds, say) and
   that the same step passed in another run of the same code. Then that one test runs again on the
   SAME commit and the series stands. When the fix is a change to the client, the series of that
   provider runs again on the new commit, and by the release rule only that provider's.
2. **The test's input?** Read the provider's documentation and, where it is silent, ask a probe. If
   the API refuses the input whatever a client does and a caller could send it, the client must
   refuse it before any request where the input alone shows it, and otherwise return the API's
   refusal as `Rejected` with nothing applied; the input becomes a check of item 7 or an
   observation, and the client changes as questions 3 and 4 say. If no caller would send it, the
   test takes another input and its documentation says why.
3. **The mock?** If the mock accepted what the API refused, or answers otherwise, it is wrong:
   change it to behave as observed, and see the twin or a pinning test fail with the old client.
4. **The client?** Fix it, with the observation comment of section 9.2.
5. **The standard?** A step that asks for what the provider cannot have is NOT APPLICABLE with its
   reason, never dropped; the change to this document is proposed to the maintainer.

After a fix, only the tests that exercise the changed code run again (section 12); the twin and the
gates run first.

### 9.2 Recording an observation

1. The client follows the observed behavior (hard rule 3), with a comment of this shape:

   ```text
   // Observed against the live API of <provider> on <YYYY-MM-DD> (<test or probe name>): <what was
   // sent, what the API answered, what the documentation says if it differs>.
   ```

2. The mock is changed to behave as observed: one that agrees with the client by construction proves
   nothing.
3. A mock-backed test pins each observation, so that the default run fails if the behavior is lost.
4. `PROVIDERS.md`, `CHANGELOG.md` and the design document change in the same change as the behavior.

## 10. Safety rules

1. **Never write at a zone apex**, with one exception: the apex test and the probe P7 of section 14,
   which write only at the apex of a throwaway zone that no parent delegates, named by
   `ZONEWRIGHT_LIVE_<ID>_APEX_ZONE`, or of a zone on a local server (`tests/rfc2136_servers.rs`),
   and put back what they changed. The one delegated zone written at its apex is reg.ru's test zone,
   and there only MINIMUM of its SOA, set back at the end (section 14). A probe once removed a
   provider's implicit apex record.
2. **Everything written is deleted** by identifier, or by name and type, also on failure, and only
   what the run wrote. Nothing is listed and deleted by pattern; after a killed run the names the
   log announced (`live: <test>: writes at ...`) are deleted by hand, and the test is run again. The
   one exception is the `cleanup` mode of the `live/scripts/live-probe-050-<id>.sh` scripts, which
   removes only names of the script's own exact form `<prefix>-p050-<8 hex digits>` (as one whole
   label, and a throwaway zone named exactly `<prefix>-p050-<8 hex digits>.com` where a mode of the
   script creates zones) left by a crashed run, and is run only when no other run of that script is
   live.
3. **Leftovers** are the names with a label that begins with `zw` or `_zw`. Where a listing can hide
   names (underscore names at one provider), the announced names are read one by one.
4. **No request during a rate refusal.** No test of that provider starts until the stated wait has
   passed (15 minutes when none is stated). Where the provider refuses in a short window, the runner
   leaves that window between tests.
5. **Credentials** live only in the private file, and are never printed, logged or put into a
   report. A fixture is synthetic, never a capture (`AGENTS.md`, "Tests").
6. **No real names in anything committed**: not the zone, not account identifiers, not addresses,
   not the names of the maintainer's applications. Reports and comments use `example.org`,
   `192.0.2.0/24` and `2001:db8::/32`.
7. **One zone, one test at a time**, and no other writer in the zone during a run.

## 11. The criterion for "Verified" and the row

A provider is judged verified when all of these hold:

1. The final series (step 11) passed on the release commit (section 8, release rule), every server
   of a zone delegated to the provider asked, and the twin and the gates are green on that commit.
2. Every step of section 8 is PASSED, NOT APPLICABLE or NOT COVERED with its reason.
3. Every item about the provider in section 13.4 is answered by an observation or is NOT COVERED.
4. The probes P1 to P6 are recorded.
5. The zone's count is as before and no leftover remains.

Only the maintainer decides a promotion. The `verified` flag in the provider's metadata and its row
in `PROVIDERS.md` (moved to "Verified against the live API") change in the same commit. Later reruns
go into the provider's record; the row changes only when what it states changes.

The "Verified" cell has a fixed shape:

```text
<YYYY-MM-DD> (commit <12 hex digits>, that of the final series), <the runs: the live tests and probes of
plain requests; the account's plan wherever a bound depends on it, or the kind of account; "against a zone delegated to the provider">: <the covered
items, comma-separated, in this order: the connection check, the listings, TXT values (add and
remove; the forms), the types written, names, targets, the TTL bounds, changes of the TTL alone,
replacements, the refusals before any request, deletes, an unknown zone, the paging, the rate limit,
the written sets as served by the zone's name servers>. Not applicable: <item> (<reason>); ... Not
covered: <item> (<reason>); ...
```

The "Notes" cell states the known limits in the words used for all providers ("How to read this
file" in `PROVIDERS.md`): the types written, what is not written and why, the TTL range, the TXT
rule, what the check needs, the propagation time, the pacing.

## 12. Re-verification

After a change to a verified client, or during step 9, only these are run again on the new code (the
final series is the release rule of section 8); "all" means the five tests of section 4.

| Change                                                            | Run again                                                                  |
| ----------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Request construction, authentication, retry or error mapping      | All five; P4; P6 if the rate handling changed.                             |
| A type added to or removed from the writable set, or a value form | `record_round_trip`, `assumptions`; P1 and P2 for the changed types.       |
| TXT writing or parsing                                            | `add_and_remove`, `assumptions`; P1 for the new forms.                     |
| The kept reading of TXT (`txt_boundaries`) or its forms           | `assumptions` (section 6, item 12); P1 for the kept forms.                 |
| The SOA, the apex NS rrset or their capabilities                  | `live_<id>_apex` (section 14); P7 where it is a probe.                     |
| TTL handling or the TTL range                                     | `probes`, `assumptions`; P3.                                               |
| Paging or listing                                                 | `read_only`, `assumptions`; P5.                                            |
| Pacing                                                            | `assumptions`; the sustained part of P6.                                   |
| Metadata only (the propagation timeout, capability flags)         | The test that exercises it; none for the timeout alone.                    |
| A live test's code only                                           | That test.                                                                 |
| The mock, a mock-backed test, documentation                       | None (the gates).                                                          |
| Shared code (the classes (b) and (c) of the release rule)         | The gates for all; live, the tests of each provider whose path it changes. |
| A change the provider announces (an API version, a new limit)     | All five and the probes the announcement concerns.                         |

A provider loses the flag, and its row returns to "Implemented, not yet verified", when a rerun
fails and the failure is not fixed in the same change, when the API is seen to behave otherwise than
its row states, or when the client changed without the reruns this table asks for. The flag and the
row change in one commit, and the observation goes to the design document.

## 13. The provider's record

One page per provider, filled by the operator and kept outside the repository; the repository holds
the row, the test documentation and the design items, not this page.

```text
Provider / ID: ______________   Series commit: ____________   Dates: ________________
Account and plan: ______________   Token scope: ______________   Name servers (count): ___
Records before / after: ____ / ____   Leftovers (names read): ______________________

Step  result (PASSED / FAILED / NOT APPLICABLE / NOT COVERED)  log or evidence
 3 read_only ____   5 add_and_remove ____   6 record_round_trip ____   7 probes ____
 8 assumptions ____ (requests ___, waits ___, duration ___)   10 P6 ____
 11 series ____   12 leftovers ____   13 timeout ____   14 items ____

Probes  P1 ____  P2 ____  P3 ____  P4 ____  P5 ____  P6 burst ____ / sustained ____
Assumption hits (section 2.1, item 4): ___; as checks: ___; NOT COVERED: ___
Failing steps and their answers (environment / test / mock / client / standard):
  - ______________________________________________
Not applicable, each with its reason:  ______________________________________________
Not covered, each with its reason:     ______________________________________________
Largest wait ____ s; default_propagation_timeout ____ s (raised: yes / no)
Reruns after the promotion (date, commit, tests, probes): _____________________________
Recommendation: promote / not yet because ________   Promotion commit: ____________
```

## 14. The apex test

The SOA (`get_soa`, `update_soa`) and the NS rrset at the zone apex (`set_rrset` under
`Expect::Matches`) are written only at an apex, and a wrong write there can make a zone unreachable,
which no cleanup repairs once the parent's resolvers cache it. So they are tested apart from the
five tests of section 4, in a zone that nobody depends on.

**The zone.** A throwaway zone created for the test at the provider and named by
`ZONEWRIGHT_LIVE_<ID>_APEX_ZONE`: never the zone of the series, nor one that contains it or lies
within it, and never delegated by its parent. `common::live::apex_client` refuses such a zone before
any request: one related to the series zone, and one the public DNS delegates (the inspector's
default discovery finds the name's zone; a delegated zone is its own). The test needs the
`inspector` feature for that check. Where the provider's name servers do not answer a zone that is
not delegated, what they serve is NOT COVERED and the API's read after each write is the evidence.
For RFC 2136 the zone is that of a local BIND, Knot DNS or PowerDNS server
(`tests/rfc2136_servers.rs`, run with `--ignored --test-threads 1` on loopback); no provider and no
delegation are involved.

**The exception.** reg.ru has no throwaway zone (a zone exists only for a registered domain), and
the maintainer allowed one write at the apex of its delegated test zone: `live_regru_apex` changes
MINIMUM of the SOA (`zone/update_soa`) by an hour and sets it back, also when the body failed. The
TTL of reg.ru's SOA is never written: it is the TTL every record of the zone is served with.

**The test**, `live_<id>_apex`, for every provider whose client offers `update_soa` or writes the
apex NS rrset (`common::live::apex`, the steps `common::apex::apex_steps`, which the mock twin
`<id>_apex_steps_hold_against_the_mock` runs against the mock):

1. The SOA fields and the apex NS rrset are read and printed before anything is written, so that
   they can be put back by hand.
2. `get_soa`. Each field of `soa_fields` in turn is changed to another value (a time by an hour, a
   name to a generated one under the zone, the serial by one), read back by `get_soa`, and the same
   update again is `Unchanged`; every other field keeps its value, the serial excepted. Two fields
   the provider sets together (MINIMUM and the TTL at Gcore and DigitalOcean) are changed in one
   update, with one value, and each named alone is refused before any request. A field the account's
   plan decides (`soa_fields_by_plan`) may be refused with `Rejected`, which is recorded. Every
   field outside `soa_fields`, an empty update and the provider's default as the TTL are refused
   before any request; a serial that does not follow the one read is refused after the read.
3. Where the apex NS rrset is written: `Any`, `Absent` and a delete refused before any request; the
   set widened by `ns-zw-<16 hex digits>.<zone>` under `Matches` of the set read, read back, the
   same again `Unchanged`, and the set read first written back. Where it is not written, the write
   is `Unsupported` (part `ApexNs`) before any request.
4. The cleanup, after the body however it ended: every field of `soa_fields` but the serial and the
   apex NS rrset are put back as read in step 1 (`common::live::restore_apex`). After a rate refusal
   nothing is sent (section 4, rule 5), and what to put back is in the log.

The test fails when a field of `soa_fields` was not taken (outside the plan rule above) or the apex
NS replacement failed where the client offers it.

**Probes.** Plain requests by the operator's script, never through the client:

| Probe | Question                        | What is done                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Recorded                                                                                                                                             |
| ----- | ------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| P7    | What the provider takes at apex | Where an extra waits for a probe (run on 2026-12-09 at Cloudflare, Gcore, Yandex Cloud and DigitalOcean, design section 13.4 item 47; waiting: Route 53, whether a batch of the SOA's or apex NS set's `DELETE` as read and `CREATE` is taken, or only an `UPSERT`, item 48): create the throwaway zone (the same refusals as the test), read the SOA and the apex NS, change each candidate field and an apex NS target, read back, ask the assigned servers directly (`ZONEWRIGHT_LIVE_<ID>_APEX_SERVERS`); delete the zone and confirm by a read of its old identifier. | Per field and action: taken, refused (status, text) or silently kept; the serial before and after; the plan; the zone's status and any charge shown. |
| P8    | Whether DS is written           | Run on 2026-12-09 at Cloudflare, Porkbun and Gcore (item 55); waiting at Yandex Cloud, Selectel v2, DigitalOcean, nic.ru and reg.ru (items 58 to 60). At a name of a delegation under a generated label of the series zone (an NS set written first, as in `live_<id>_probes`): a DS rrset created, read back, asked at the parent's servers (`Inspector::discover_zone_for`), deleted with the NS set. Never at the apex.                                                                                                                                                 | Accepted or refused; the content form listed; the record served by the parent's servers.                                                             |

A capability is switched on for exactly the fields and actions P7 or P8 saw taken and read back, in
the commit that records the observation.
