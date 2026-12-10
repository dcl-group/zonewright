# zonewright design: Semantics and invariants

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 3. Semantics and invariants

### 3.1 Checks made before any request

Every operation that takes a zone and a name performs these checks first, in this order, and makes
no network request if one fails. Token requests count as network requests.

1. The operation is supported (`Error::Unsupported`), and for record-level operations the type can
   be read or written (`Error::UnsupportedRecordType`). A part of the operation the provider does
   not offer is `Error::Unsupported` with its `OperationPart`: the kept reading of TXT (a set or an
   `Expect::Matches` of that reading, a kept read), and a field of `update_soa` outside
   `soa_fields`. A write of the apex NS rrset where `apex_ns` is `NotWritable` is refused the same
   way, at check 4.
2. The zone is neither the root nor a wildcard name, and the type is not a meta type
   (`Error::InvalidInput`).
3. `name.is_within(zone)` (`Error::NameOutsideZone`). The comparison is by labels: `badexample.org.`
   is not within `example.org.`.
4. The request fits the provider: a TTL that `Capabilities::accepts_ttl` accepts, a TXT value the
   client's encoding can carry (section 4.4), the number of records within the provider's limit, an
   `Expect::Matches` set with the operation's name, type and reading of TXT, an apex NS write under
   `Expect::Matches` only, no DS write at the zone apex, an SOA update that names a field and keeps
   to the provider's documented bounds (`Error::InvalidInput`).

One validation cannot happen before a request: whether a non-canonical member of a set may be
written depends on what is at the provider (section 4.9). It is made right after the operation's
read and before any write.

A test per client asserts check 3 together with an empty request log at the mock.

### 3.2 Idempotency

Every operation can be repeated after any outcome, including an error and a dropped future, and
converges on the same provider state:

- a repeated `add_txt_value` finds the value and returns `AlreadyPresent`;
- a repeated `remove_txt_value` returns `NotPresent`;
- a repeated `set_rrset` returns `Unchanged`; a repeated `delete_rrset` returns `NotPresent`;
- reads have no effect.

To make the "no change" outcomes true, a write operation always reads the current state first and
skips the write when nothing would change. The exceptions are the two providers that cannot be read
(section 3.5, "blind writes").

Dropping the future of an operation is allowed at any await point. What it can leave behind is a
write whose outcome the caller does not know, which is the same situation as an error whose
`maybe_applied()` is true (section 5.3); a dropped future has no error to ask, so the caller has to
assume it. Per-name locks are released on drop. Clients that keep process-local memory of unfinished
writes record their intent before the request that creates the unfinished state, not after it fails
(section 11.3, nic.ru), so a dropped future cannot make the client mistake its own leftovers for
someone else's. At nic.ru that record stays unconfirmed when the future is dropped while a request
is in flight, and the client does not act on staged changes it cannot show to be its own: if the
zone has staged changes, it is refused until a person commits or rolls them back, so there a repeat
after such a drop can end in `Error::Rejected` rather than in the converged state.
`Capabilities::cancel_safe` says so to an application: it is false for nic.ru and true for every
other provider, where the paragraph above is the whole of it (section 13.3, decision 118).

The crate does not say whether a write that was dropped, or that ended with an open outcome, is
still in flight at the provider: a client keeps no record of its calls, and nothing is persisted
(section 13.3, decision 114). An application waits for the call instead of dropping it, or reads the
rrset and repeats the write.

Stopping a call is the alternative to dropping it (section 3.9): under a `StopSignal` a call ends
only at a safe point, never abandons a write in flight, finishes the settling sections it is in
(nic.ru's edit and commit), and returns `Error::Stopped` with `maybe_applied` as for any error. It
is the way to bound a call at nic.ru, where a drop is not safe, and at least as safe as a drop at
the same point everywhere else.

### 3.3 Per-name serialization

All mutating operations on one owner name are serialized inside a process (hard rule 2).

- The lock is an async mutex keyed by the absolute owner name (`DomainName`). The key does not
  include the record type, the zone or the provider. Two accounts that happen to host the same name
  contend needlessly; that is harmless and rare, while a key that included the client would stop
  serializing two clients of the same account, which an application creates whenever it rebuilds a
  client after a settings change.
- The locks live in `Context`. They are created on first use and removed when no operation holds or
  waits for them, so the map does not grow with the number of names ever touched.
- A lock is taken after the checks of section 3.1 and held for the whole operation: the read, the
  write, automatic retries and the polling of a provider-side operation. An operation takes at most
  one name lock. A client that also needs a zone-wide lock (nic.ru) takes the name lock first and
  the zone lock second.
- Read operations (`list_rrsets`, `get_rrset`, `list_zones`, `check`) take no name lock. The nic.ru
  client's `list_rrsets` and `get_rrset` take its zone lock, so that they never see this process's
  edits between staging and commit, and refuse a zone with staged changes that are not under a
  confirmed mark of this process (section 11.3).
- Waiting for the lock has no timeout of its own. Its length is bounded by the bounded duration of
  the operations ahead (section 3.7). The wait is a safe point (section 3.9): a call under a
  `StopSignal` that is stopped while it queues returns `Error::Stopped` with `maybe_applied` false,
  since the lock is taken before any request; the holder is not affected unless it shares the
  signal. Dropping the waiting future is safe too (section 3.2).

What this does and does not guarantee:

- Within one process and one `Context`: two operations on the same name never interleave, so a
  read-modify-write by this crate is never overwritten by another one from this crate.
- Across processes, or against changes made in the provider's control panel, the lock gives nothing.
  What holds there depends on the provider and is described per operation in sections 3.4 and 3.5
  and per provider in the table of section 11.

### 3.4 Record-level operations

`list_rrsets(zone)` returns every rrset the provider reports for the zone, of every type, including
SOA and the apex NS set, sorted by name and then type. All pages are read; a listing that does not
end within the client's page and size limits is `Error::Protocol`, never a truncated result (the
limits are in section 5.4). Values are canonical `RecordData` where the provider's text parses, and
non-canonical data otherwise (section 4.9). Records a provider marks as disabled are not part of the
result. A type the provider reports that is outside `Capabilities::record_types` is still listed.
What cannot be an `RrSet` at all is not dropped: it gets an entry in `ZoneListing::skipped` with the
owner name (the zone's name when the owner is not a valid name), the provider's type name and the
reason (a type name that maps to no `RecordType`, a set that is not plain records, an owner name
outside the rules of section 2.1), and the client logs one `WARN` event per listing with the number
of skipped sets. An application that reconciles a zone can thus see that there is something at a
name it must not treat as empty. The result is a snapshot; nothing guarantees it is still current
when the application acts on it, which is what `Expect` is for.

`get_rrset(zone, name, rtype)` returns that one rrset or `None`. For a type the client reads
(`Capabilities::can_read`), it is the same data `list_rrsets` would return for that name and type. A
type outside `Capabilities::record_types` is `Error::UnsupportedRecordType` before any request
(section 3.1), although `list_rrsets` lists such a set; a set the record model cannot hold (two
records of a singleton type), which `list_rrsets` reports in `skipped`, is `Error::Protocol`.

`set_rrset(zone, rrset, expect)`:

1. Checks of section 3.1; lock the name; read the current rrset.
2. Evaluate `expect` against what was read. `Absent` with an existing rrset, or `Matches(prev)` with
   a different or missing rrset, is `Error::PreconditionFailed` and nothing is written. `Matches`
   compares the member sets, and the TTL only if `prev` has one.
3. If the current rrset already equals the requested one (members, and TTL when the request has
   one), return `Unchanged` without a write.
4. Write. The result is `Created` or `Replaced`.

"Replace" means: after the call the published values of that name and type are exactly the members
of `rrset`. How it is carried out depends on the provider's native unit:

- Rrset APIs with a conditional whole-set write (`Preconditions::Atomic`: Route 53, Yandex Cloud,
  Azure DNS and Google Cloud DNS; RFC 2136 through update prerequisites, section 11.3): one request
  carries the full new set together with the old set as the client read it (Route 53 `DELETE` +
  `CREATE` in one change batch, Yandex Cloud `deletions` + `additions`), so the provider refuses the
  write if the rrset changed in between. For Google Cloud DNS this holds for an rrset that exists;
  for a new one it rests on an assumption that open point 38 holds back for a live run. This holds
  for every write, not only when `expect` is `Matches`. After such a refusal the client runs the
  operation once more from step 1. That evaluates `expect` against the new state and can end in
  `PreconditionFailed`; if the second write is refused as well, the result is `Error::Conflict`.
- Rrset APIs with an unconditional whole-set write (`Preconditions::ReadThenWrite`: Selectel v2,
  Cloud.ru, Hetzner, deSEC, Gandi, Gcore and EdgeCenter): one request carries the full new set (at
  Hetzner, a TTL change of an existing rrset is a second request, the `change_ttl` action, so its
  `atomic_rrset_write` is false), and the comparison in step 2 and the write in step 4 are separate
  requests. A change made by another process between them is overwritten and not detected. To keep
  that window at one round trip, the transport does not repeat such a write on its own (section
  5.3): a failed write is the operation's error, and the caller's repeat starts with a fresh read.
- At a whole-set API (both kinds above), a name that holds several published records of a singleton
  type, which such an API should not return, is `Error::Protocol` for `get_rrset`, `set_rrset` and
  `delete_rrset` alike, and nothing is written: the client does not write over a set it cannot
  represent, and the name has to be repaired at the provider.
- Per-record APIs (Cloudflare, DigitalOcean, DNSimple, nic.ru, OVHcloud, Porkbun, reg.ru, Timeweb
  Cloud, VK Cloud, Yandex 360): the client computes the difference between the records read and the
  records wanted, creates the missing ones and deletes the extra ones by their identifiers. Records
  present in both are not touched. All requests are computed from the one read and handed to the
  client as a whole (the `check_plan` hook) before the first is sent, so a request the client knows
  the API refuses ends the operation with nothing written. They are sent in a fixed order: records
  in the order of the read, new values in the order of the requested set. For types that allow only
  one record (CNAME, SOA, DNAME, ALIAS, ANAME), two published records never exist, not even for one
  request: surplus records are deleted first, and the last of them is updated in place to the new
  value if the API can; otherwise the new value is created after the deletes. For all other types
  the order is: enabling of disabled records with a requested value, TTL changes, creates, deletes;
  so the name never loses all its values. A TTL change is applied to every record. The sequence is
  not atomic: if it fails part-way the rrset holds a mixture, the error is returned, and repeating
  the call completes the change because step 1 reads the mixture and step 4 computes the remaining
  difference. A name that holds several published records of a singleton type (which `get_rrset`
  answers with `Error::Protocol`, since the model cannot hold it) is repaired by `set_rrset` and
  `delete_rrset` instead of refused: the rrset counts as present and equal to no set, the surplus
  records are deleted first, and a record that already holds the requested value is the one kept.
- At a name where the client's read shows a CNAME (hook `holds_cname`) or other data (hook
  `holds_other_data`), a `set_rrset` of other data, or of a CNAME, is `Error::InvalidInput` after
  the read and before any write. Where the read does not tell, the write is sent and a refusal by
  the provider is mapped as any other. A whole-set client can also ask for a second read immediately
  before each write (hook `reread_before_write`, used by Cloud.ru); a change since the first read is
  then `Error::Conflict` with nothing written.

Attributes of existing records that the model does not carry (a per-record disabled flag, a comment,
a description) are preserved by a write wherever the API returns them. A requested value that exists
as a disabled record is enabled rather than duplicated. Disabled records that are not among the
requested values stay disabled and stay in place.

`delete_rrset(zone, name, rtype, expect)` removes all published values of that name and type.
`Expect::Absent` is `Error::InvalidInput`. A missing rrset is `NotPresent`. `Matches` is evaluated
as for `set_rrset`. On per-record APIs every record of the set is deleted by identifier. A delete
answered "not found", of one record or of a whole rrset, is done only when a new read, under a zone
identifier looked up afresh, no longer finds the record's value or the rrset; otherwise the zone
changed after the read and the result is `Error::Conflict` (sections 3.5 and 3.8).

TXT data is read and compared in one reading per operation (section 4.4): a write in the reading of
its set, a delete in that of its `Expect::Matches`, a read in the one asked for. A set or an
expectation of the kept reading at a provider whose `txt_boundaries` is not `Kept` is
`Error::Unsupported` (part `TxtBoundariesKept`) before any request; an `Expect::Matches` set of the
other reading than the written one is `Error::InvalidInput` before any request. Comparison stays
textual, within the reading. A write of the joined reading never changes the strings of a record the
provider holds and the set keeps: such a member is written back as read (section 4.9). A kept write
sends exactly the requested strings or nothing; a string form the client has not seen the provider
store is `Error::InvalidInput` after the read and before any write (`can_send`).

Guard rails, as `read_only_types` or explicit refusals:

- SOA is never written by `set_rrset` or `delete_rrset` (`Error::UnsupportedRecordType`, whatever a
  provider's type set says): the provider owns parts of it and a whole-record write cannot promise
  the result. Its fields are changed by `update_soa` (section 3.10).
- The NS rrset at the zone apex is written by `set_rrset` only where `Capabilities::apex_ns` allows
  it, and only under `Expect::Matches`: where it is `NotWritable`, `Error::Unsupported` (part
  `ApexNs`; until 0.4 every write was `Error::InvalidInput`); with `Expect::Any` or
  `Expect::Absent`, `Error::InvalidInput`; both before any request. Where it is
  `WritableKeepingProviderServers` the client refuses a set without the provider's own servers after
  the read and before any write. A `delete_rrset` of it is `Error::InvalidInput` at every provider.
  The per-record order above (creates before deletes) keeps an NS record at the apex throughout. The
  crate never compares the set with the delegation in the parent zone; a wrong set can make the zone
  unreachable (decision 142). NS rrsets below the apex (delegations) are ordinary data.
- A DS rrset is data of the parent zone, at the name of a delegation (RFC 4034 section 5; RFC 4035
  section 3.1.4.1). `set_rrset` of one at the zone apex is `Error::InvalidInput` before any request,
  at every provider whose capabilities let DS through check 1 (a provider without DS refuses it
  there, with `UnsupportedRecordType`): the request names the wrong zone, the child's, where the set
  would be published to no resolver that asks for it, so it is the caller's error and not a limit of
  the provider. `get_rrset` and `delete_rrset` of a DS rrset at the apex are ordinary, so that a
  stray set can be seen and removed. Below the apex a DS rrset is ordinary data: the layer does not
  check that an NS rrset is at the same name, since that would take a second read the operation does
  not make (the reason a CNAME next to other data is checked only where the read shows it), and the
  providers that require one refuse the write themselves. Whether a provider writes DS at all is its
  type set (`Capabilities::record_types`, `read_only_types`): DS is writable where
  `can_write(RecordType::DS)` holds, as for any type (decision 146).
- Rrsets a provider cannot express as plain records (Route 53 alias and routing-policy sets,
  Cloud.ru records with GSLB links) are never modified. A TXT value operation that meets one fails
  with `Error::Rejected`. A listing reports them in `ZoneListing::skipped` with
  `SkipReason::NotPlainRecords`.
- A CNAME owner has no other data (RFC 1034 section 3.6.2; RRSIG and NSEC excepted, RFC 4035 section
  2.5). The operations read one name and type, so whether the name holds other data is known only
  where the client's read already shows it (a read that returns every record of the name). There, a
  `set_rrset` of a CNAME at a name with other data, or of another type at a name with a CNAME, is
  `Error::InvalidInput` after the read and before any write. Elsewhere the write is sent and the
  provider's refusal is returned as any other refusal; no request is made only to find out. The TXT
  value operations do not make this check: their write is sent and a refusal is returned as any
  other; an application that may meet a CNAME at a challenge name follows it first
  (`dns01::follow_cname`).

### 3.5 TXT value operations

Contract of `add_txt_value(zone, name, value, ttl)`:

- After `Ok`, the TXT rrset at `name` contains `value`.
- No other value of the rrset is removed or altered, and the TTL of an existing rrset is not changed
  (section 3.6).
- If the value is already present, nothing is written and the result is `AlreadyPresent`.

Contract of `remove_txt_value(zone, name, value)`:

- After `Ok`, the TXT rrset at `name` does not contain `value`.
- No other value is removed. The rrset is deleted only when `value` was its only value. A value that
  is not present is never a reason to delete anything: an rrset holding a single foreign value is
  left alone and the result is `NotPresent`.
- A missing rrset or a missing value is `NotPresent`, a success.

Values are compared as TXT data, byte for byte, after the provider's text has been decoded by the
rules of section 4.4; quoting and splitting into character-strings play no role. If a provider holds
several records with the same value, removal removes all of them.

How "never overwrite, never delete a foreign value" is achieved depends on the native unit, and with
it what holds across processes:

| Native unit                                                                                          | Add                                                                                           | Remove                                                      | Against a concurrent writer outside this process                                                                                                                                                                                                               |
| ---------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Individual records with identifiers                                                                  | read the name's TXT records; create one record                                                | read; delete the records with that value by identifier      | Foreign values are never part of a request, so they cannot be lost. A duplicate of our value is possible. A provider with a zone-wide commit and rollback (nic.ru) can still publish or discard edits another writer staged but did not commit (section 11.3). |
| Rrset with value-level add/remove calls (Hetzner, Gandi)                                             | read; ask the provider to add the value                                                       | read; ask the provider to remove the value                  | Same as above                                                                                                                                                                                                                                                  |
| Rrset replaced whole, with a conditional write (Route 53, Yandex Cloud, Azure DNS, Google Cloud DNS) | read; write old set + value, conditional on the old set                                       | read; write old set − value (or delete), conditional        | The provider rejects the write if the rrset changed; the client returns `Error::Conflict`                                                                                                                                                                      |
| Rrset replaced whole, no conditional write (Selectel v2, Beget, deSEC, Gcore, EdgeCenter)            | read; write old set + value                                                                   | read; write old set − value (or delete)                     | A value another process adds between the read and the write is lost. Not detectable                                                                                                                                                                            |
| Rrset replaced whole, no conditional write, re-read first (Cloud.ru)                                 | read; modify; read again and compare; write                                                   | same; a sole value is re-read immediately before the delete | The window shrinks to one request but does not close. A detected change is `Error::Conflict`                                                                                                                                                                   |
| DNS UPDATE (RFC 2136)                                                                                | read by query (records found: is the name in use, or a wildcard's answer); send "add this RR" | read; send "delete this RR"                                 | The server applies the single-RR change; other RRs are not in the message                                                                                                                                                                                      |
| Add-only slots (acme-dns)                                                                            | send the value unless this process already sent it (section 11.3)                             | not possible                                                | Not applicable                                                                                                                                                                                                                                                 |

Rules common to all of them:

- The read in "read, then write" is mandatory and must be complete. A client never writes a whole
  set after a read that failed, was truncated, or did not have the expected shape.
- When a whole-set write carries foreign values, they are written back exactly as the provider
  returned them (same text, same per-record attributes), not re-encoded from the crate's model. A
  foreign value whose text the client's dialect cannot decode is treated the same way: it is kept as
  opaque text, is never equal to the value being added or removed, and is written back unchanged. It
  does not make the operation fail.
- A delete answered "not found" is not done on the strength of that answer alone. The record may be
  gone, by an earlier attempt of this operation or by someone else; but the same answer comes when
  the zone identifier the client used went stale, or when the domain was deleted and created again
  with the value under a new record identifier, while the value is still published. For one record
  of a per-record API the delete is done when a new read, under a zone identifier looked up afresh,
  no longer finds the record's value; when it still finds it, the result is `Error::Conflict`
  (section 3.8). The delete of a whole rrset (the last value of a whole-set provider) is sent once,
  and its "not found" is a success only when a new read finds no rrset; otherwise the result is
  `Error::Conflict` as well.
- A create of a whole rrset whose refusal the provider does not document for an existing rrset is
  followed by a new read: an rrset found there now was created by another writer after the
  operation's read, nothing of it was overwritten, and the result is `Error::Conflict`; otherwise
  the refusal is the error.
- Each row of the table corresponds to a value of `Capabilities::txt_values`: `PerValue` for the
  first two rows and for RFC 2136 (thirteen clients: Cloudflare, DigitalOcean, DNSimple, Gandi,
  Hetzner, nic.ru, OVHcloud, Porkbun, reg.ru, RFC 2136, Timeweb Cloud, VK Cloud and Yandex 360),
  `Conditional` for Route 53, Yandex Cloud, Google Cloud DNS and Azure DNS, `ReadThenWrite` for
  Selectel v2, Beget, Cloud.ru, deSEC, Gcore and EdgeCenter, `Rotating` for acme-dns. At the six
  `ReadThenWrite` providers hard rule 2 ("someone else's value is never deleted") holds against this
  process and every other user of the same `Context`, but not against a writer outside it; no client
  code can change that, because their APIs offer neither a per-value call nor a condition. An
  application for which that is not acceptable reads the capability and does not share such names
  with other writers (open point 14).
- `Conflict` is retryable: the next attempt reads the new state. On a conditional-write provider the
  client itself repeats the read-and-write once before returning `Conflict`; this is the one place a
  client repeats a write, and it is safe because the rejected write did not happen.
- Blind writes. Two clients cannot always read: an RFC 2136 server may allow the key to update but
  refuse its queries, and acme-dns has no read at all. In that case the client sends the idempotent
  change and returns `AddOutcome::Accepted` or `RemoveOutcome::Accepted`. It does not guess
  `Created` or `Removed`.
- acme-dns cannot remove a value. `remove_txt_value` returns `Error::Unsupported` and its capability
  flag is false. The application decides that a missing removal is acceptable there (the server
  keeps the two most recent values); the crate does not report a success it did not perform.

The value operations are implemented once, generically (`values.rs`), over three private traits on a
common base trait `TxtBase`, one per native shape: `PerRecord` (which RFC 2136 also uses),
`ValueCalls` and `WholeSet`; a client supplies the reads and writes of its API. acme-dns, which has
no read, is outside this layer. The outcome computation and the foreign-value rules are therefore
the same code for every provider and are tested once against an in-memory backend in addition to the
per-provider tests.

The record-level operations of section 3.4 have a parallel layer in `rrsets.rs`: a base trait
`RrsetBase` and two shape traits that carry the hooks named in section 3.4. `WholeSet` serves Route
53, Yandex Cloud, Selectel v2, Cloud.ru, Hetzner, RFC 2136, Azure DNS, deSEC, Gandi, Gcore,
EdgeCenter and Google Cloud DNS, and has the hooks `reread_before_write` (with `same_snapshot`),
`check_write`, `holds_cname` and `holds_other_data`. `PerRecord` serves Cloudflare, DigitalOcean,
DNSimple, nic.ru, OVHcloud, Porkbun, reg.ru, Timeweb Cloud, VK Cloud and Yandex 360, and has
`check_plan`, `updates_in_place`, `holds_cname` and `holds_other_data`. These two share their names
with traits of `values.rs` but are separate traits: the shape of a client can differ between the
layers (RFC 2136 is `PerRecord` for TXT values and `WholeSet` for rrsets, and Hetzner and Gandi are
`ValueCalls` for TXT values and `WholeSet` for rrsets). There is no `rrsets.rs` counterpart of
`ValueCalls`, and Beget and acme-dns have no record-level layer.

### 3.6 TTL policy

One rule for every write: **an existing rrset keeps its TTL unless the caller asked for another
one.** A write can say three things about the TTL (`RrSet::ttl()`, section 2.2): nothing (`None`), a
number (`Some(Explicit(n))`), or the provider's default (`Some(ProviderDefault)`).

- `add_txt_value` and `remove_txt_value` never change the TTL of an existing rrset. The `ttl`
  argument of `add_txt_value` is used only when the rrset is created: a number, the provider's
  default, or with `None` the client's `ttl` setting.
- `set_rrset` with a number sets it, and with the provider's default gives the rrset the provider's
  default. With `None` it keeps the TTL of the existing rrset, a provider's default included, and
  uses the client's `ttl` setting for a new one. An rrset exists when it has a published record: one
  whose records are all disabled (section 3.4) is new, the write reports `Created`, and every record
  it publishes, a disabled one it enables included, gets the setting, so the set has one TTL
  (decision 105).
- The `ttl` setting is itself a number or the provider's default (section 2.8), so "the provider's
  default" can be the client's default for new sets.
- A request is checked before any request (section 3.1, check 4) by `Capabilities::accepts_ttl`: a
  number within `Capabilities::ttl`; the provider's default where `provider_default_ttl` is not
  `Absent`. At a `ForNewRecords` provider (none at present; Timeweb Cloud was one until
  decision 126) a write that would turn an existing explicit TTL into the default is `InvalidInput`
  after the read and before any write.
- Where the provider cannot set a TTL (`TtlSupport::NotSettable`), a number is `InvalidInput`; the
  provider's default and `None` are accepted, and every set it reads has the provider's default.
- Where the API stores a TTL per record (`TtlSupport::PerRecord`), the TTL of a set that was read is
  the smallest explicit TTL among its records, else the provider's default when a record has it,
  else not stated. A write with a TTL (a number or the default) sets it on every record and is
  `Unchanged` only when every record already has it; a record added to an existing set gets the
  set's TTL as read. A set whose records mix the default and numbers therefore reads with the
  smallest number, does not match an expectation of the default, and a round trip writes that number
  to its records with the default, as it does for records with larger numbers.
- Where the provider has a default (`provider_default_ttl` not `Absent`), a set that has it reads as
  `Some(ProviderDefault)`; a write with `None` leaves it so, and a write of the set as read is
  `Unchanged`. How each client asks for the default is in section 11.3 (Cloudflare `ttl: 1`; Hetzner
  a create without `ttl` and `change_ttl` with `null`; nic.ru a record without `<ttl>`).
- Where it is `Absent`, every set the client reads should carry a TTL. If a read cannot state one (a
  value the model cannot hold, an answer without the field), the set reads with `None`, and a write
  with `None` sends the provider's value back where the client has it, and the client's `ttl`
  setting otherwise; it never sends "no TTL". A conformance test lists the level per provider with
  its reason.
- One exception, RFC 2136 without read access: when the server refuses the client's queries, the TTL
  of the existing rrset is unknown, the add is sent with the client's `ttl`, and common servers then
  apply that TTL to the whole rrset (RFC 2136 section 3.4.2.2 leaves the rrset with one TTL). The
  outcome is `Accepted`, which already says the prior state was not seen.
- Where a provider requires all records of an rrset to share a TTL and takes it per request
  (Hetzner), the client sends the TTL it read (none for the zone's default).

The earlier record-level implementation set a fixed 3600 seconds on every add and update. That
silently rewrote the TTL of values it did not own, including short-lived challenge rrsets created by
others, because a TTL belongs to the whole rrset (RFC 2181 section 5.2). It is not carried over: an
application that wants one TTL everywhere passes it in `set_rrset`.

### 3.7 Bounded duration and provider-side operations

Every network call has a timeout, retries are bounded (section 5.3), and polling is bounded:

- Five providers complete writes asynchronously. After the write is accepted, the client polls the
  provider's operation until it finishes, at a configurable interval with a floor of 250 ms, for a
  fixed maximum number of polls:

  | Provider         | What is polled         | Default interval | Maximum polls | Setting             |
  | ---------------- | ---------------------- | ---------------- | ------------- | ------------------- |
  | Hetzner          | action status          | 1000 ms          | 120           | `action_poll_ms`    |
  | Route 53         | change status `INSYNC` | 2000 ms          | 60            | `change_poll_ms`    |
  | Google Cloud DNS | change status `done`   | 1000 ms          | 120           | `change_poll_ms`    |
  | Yandex Cloud     | operation `done`       | 1000 ms          | 60            | `operation_poll_ms` |
  | Cloud.ru         | operation `done`       | 1000 ms          | 60            | `operation_poll_ms` |

- An operation that finished with an error is `Error::Rejected` with the provider's message, or goes
  down the conditional-write path of section 3.4 (one re-run, then `Error::Conflict`) when the
  provider reports that its condition on the old set did not hold.
- A poll that fails with `Error::RateLimited` or `Error::Transient` (the provider throttles the
  status request, or the request gets no answer or a 5xx) does not end the operation while polls
  remain: such a failure says nothing about the write, and ending there turned an accepted write
  into an error whenever the status request was throttled (decided by the maintainer on 2026-11-24).
  The failed poll counts toward the maximum, and the next one is made after the interval, or after
  the wait the answer states when that is longer. A stated wait over 30 s, the longest the transport
  sleeps through itself (section 5.3), ends the polling instead.
- One poll is one status request. The request is a `GET`, which the transport would repeat up to
  twice like any idempotent request (section 5.3), sleeping through a stated wait of up to 30 s each
  time: a throttled poll was then three status requests and up to 60 s inside the transport before
  the poller waited once more, three times the bound stated below. The five clients therefore send
  the status request as a request that is sent once (`Request::look`), and the poller alone decides
  when the next one is made. Nothing is lost by that: a poll that is throttled or gets no answer is
  followed by the next poll, which is the repeat, and a cached token the provider rejects is
  replaced before the next poll. What it costs is that such a poll uses up one of the 60 or 120
  where the transport's repeat used none. A poll of a client that has to renew its token (Google
  Cloud DNS, Yandex Cloud, Cloud.ru: the token is due for renewal, or the poll before was answered
  `401`) also makes the token exchange before the status request, and the exchange is repeated like
  any idempotent request: up to three requests and two waits of up to 30 s inside that poll.
- The two answers that state a wait follow one rule: a rate-limit answer, whose wait
  `Error::RateLimited` carries, and a 503 with `Retry-After`. The transport does not repeat a 503
  that asks for more than 30 s and returns `Error::Transient`, which carries no wait; a poller that
  saw only the kind asked again after its interval, for up to 60 or 120 polls, which is what the
  transport had just declined to do once, while the same wait on a 429 ended the polling. The
  transport therefore reports the stated wait of a 503 it returns as an error to the poll that is
  under way, through a value the poll's future carries (the private module `scoped`, as for the
  listing of section 5.4), and the poller treats it as it treats the wait of a rate-limit answer:
  the longer of it and the interval up to 30 s, the end of the polling above that. The transport
  does not repeat the status request, so every 503 answer to it reaches the poller this way. Only
  the status request's answer is reported: a poll that has to obtain a new token (Google Cloud DNS,
  Yandex Cloud, Cloud.ru) makes the token exchange inside the poll, and a wait the token endpoint
  states is that endpoint's. The exchange runs with a value of its own, and a failed exchange is a
  failed poll followed by the next one after the interval. A 503 without `Retry-After` states
  nothing and is followed by a poll after the interval. The public error is unchanged: an ended
  polling is `Error::Transient` with `maybe_applied` set, as for every poll that fails.
- An operation still running after the last poll, a poll that fails in any other way, the failure of
  the last poll, or an accepted write whose answer cannot be read (no operation, change or action in
  the expected form, or a status the client does not know) is `Error::Transient`: the write was
  accepted and its outcome is unknown. Repeating the call is safe.
- The operation returns only after the provider-side operation is done, a removal included: whether
  a removal could return on acceptance is open until a read during a pending change has been
  observed (section 13.4, item 40).
- The crate does not wait for the public DNS to show a change: no operation of a client asks the
  zone's name servers or a resolver whether a change is served, and watching a record appear at the
  zone's name servers is the inspector's work, when the application asks for it (section 8). The RFC
  2136 client does talk DNS, to the one server it is configured with: updates, queries and the zone
  transfer are its API (section 11.3), and an update that server answers is a finished write like an
  HTTP answer of another provider, not an observation of what the zone's name servers serve. What a
  client waits for is the provider's own acknowledgment that a change it accepted was applied, which
  is the polling above. What that acknowledgment covers is the provider's to define. At Route 53 it
  is the status `INSYNC`, which the API reference defines as "the changes have propagated to all
  Route 53 DNS servers" (quoted in `src/providers/route53/api.rs`): there the wait does include the
  provider's own name servers, and only those. The other four report that an action, a change or an
  operation is done, and their sources say nothing of name servers.

The worst-case duration of one operation in isolation is therefore a sum of bounded terms: at most
three attempts of each idempotent request at `request_timeout` each plus back-off (a token exchange
made during a poll included), one attempt of each status request, pacing delays (section 5.7), and
the waits between the polls: one fewer than the maximum number of polls, each the interval or, after
a poll whose answer states a wait (a rate-limit answer or a 503), that wait of up to 30 s when it is
longer. With the default intervals that is at most 59 or 119 waits of 30 s, 29.5 or 59.5 minutes,
when every poll is told to wait; the rustdoc of the five settings states the figures. A call in a
process with other calls is not bounded by that sum: the per-name lock, nic.ru's zone lock, the
pacing gate and the token cache queue it behind any number of other calls, each with its own bound.

What the crate guarantees is the bound a stop enforces (section 3.9; section 13.3, decisions 26, 137
and 145): when the grace period cuts the settling work, a `StopSignal` that fires a time `D` after
the call starts bounds its return by `D + g + T`, `g` the grace period and `T` the longest single
attempt (`request_timeout`; `connect_timeout + request_timeout` for RFC 2136). The queue of the cap
on calls at a time, lock queues, pacing, token waits, repeats and their waits, polling and paging
are cut by the stop or happen before it. Without a grace period, `g` is replaced by the client's
longest settling section, the tail below.

`Provider::time_bound(operation, grace)` gives these bounds for each operation of each client, as a
function of the settings: `T`, the client's pacing interval `I`, the cap `N`
(`ContextOptions::max_concurrent_calls`) and `g`. The figures follow from the crate's own algorithm
(attempts, waits, settling sections) and those settings, never from how fast a provider answers.
`TimeBound::after_stop` is the time from the fire instant to the return; `TimeBound::whole_call` the
time of a call from its admission to its return without a stop. A finite figure follows for nic.ru's
`list_zones` and `check` when a cap bounds the pacing and token waits. Other nic.ru operations whose
requests can be counted take a zone lock. Clients sharing a context share its zone and name locks,
so a call can wait behind other clients even at a per-client cap of one (`BehindOtherCalls`).
`TimeBound::under_deadline(budget)` covers the whole call, including the admission queue, under a
deadline. It adds `budget` to `after_stop` when that bound is finite. A bound that does not follow
from the settings is `Bound::Unbounded` with the reason (`NoConcurrencyCap`, `BehindOtherCalls`,
`StepsNotCounted`; `NotStated` for an implementation outside the crate). Every figure counts the
worst case: a token exchange inside every request where the client exchanges tokens, the longest
stated wait before every repeat, every other call the cap admits queued ahead at the pacing gate and
the token cache. These bounds assume the executor polls the call and any other admitted calls ahead
of it in an uninterruptible wait when they wake. Parking such a future can hold the slot or pacing
gate and delay the call indefinitely.

The bounds in isolation and the tails after a stop without a grace period are computed by the
calculator behind `Provider::time_bound` from the constants the code uses (`src/bounds.rs`, nic.ru's
chains in `src/providers/nicru/bounds.rs`), held to the code by a request-count test that forces the
worst path of an operation against the mock and compares the requests per endpoint with the
calculator's chain, and rendered into the table below, which a test compares with this document.
Terms: `T` `request_timeout`; `P` the client's pacing interval; `a = P + T`, one attempt; `w` the
two waits between three attempts, the longest back-off (0.625 s and 1.25 s, 1.875 s together) or,
when the provider states waits, 30 s each; `A = 3a + w`, a request the transport repeats; `F = A`, a
token exchange. nic.ru: `G` a listing and `N` a request sent once (an edit, a commit, a rollback);
with the cached token valid `G = A` and `N = a`; strictly a token exchange can happen inside every
send and a listing answered with error 4097 is sent once more with a new token, so `G = 2(F + A)`
and `N = F + a`. The table gives isolated request-chain costs at the defaults (`T` 30 s, `P` 500
ms). It excludes waits for zone and name locks and for other calls at the pacing gate or token
cache. At a cap of one, the strict, stated-waits column gives the whole-call bounds for `list_zones`
and `check`, and the request-chain costs for the settling tails shown.

At nic.ru, the number of records at the start of a singleton repair can exceed one. A `set_rrset`
that replaces a singleton stages every delete and the create after the first delete starts, even
past the grace period. Its after-stop bound is `Unbounded::StepsNotCounted`, including with grace. A
`delete_rrset` of a singleton can stage all its deletes in one settling section without grace, so
its after-stop bound is also `StepsNotCounted` in that case. With grace the deletes and the
settlement obey it, so the bound is `grace + request_timeout`. The two-record-edit tail in the table
is an isolated example for operations with at most two edits remaining.

<!-- bounds:nicru:begin -->

| Operation                              | Bound                                    | Cached token, back-off | Cached token, stated waits | Strict, back-off       | Strict, stated waits   |
| -------------------------------------- | ---------------------------------------- | ---------------------- | -------------------------- | ---------------------- | ---------------------- |
| `add_txt_value`                        | `4G + 10N + 1.8 s`                       | 680.3 s (11 min 20 s)  | 912.8 s (15 min 13 s)      | 2734.6 s (45 min 35 s) | 4245.8 s (70 min 46 s) |
| `remove_txt_value`, one record         | `4G + 10N + 1.8 s`                       | 680.3 s (11 min 20 s)  | 912.8 s (15 min 13 s)      | 2734.6 s (45 min 35 s) | 4245.8 s (70 min 46 s) |
| `remove_txt_value`, two records        | `4G + 14N + 2.4 s`                       | 802.9 s (13 min 23 s)  | 1035.4 s (17 min 15 s)     | 3230.7 s (53 min 51 s) | 4974.4 s (82 min 54 s) |
| `set_rrset`, `delete_rrset`, one edit  | `max(4G + 7N + 1.2 s, 3G + 10N + 1.8 s)` | 588.2 s (9 min 48 s)   | 820.7 s (13 min 41 s)      | 2362.3 s (39 min 22 s) | 3699.2 s (61 min 39 s) |
| `set_rrset`, `delete_rrset`, two edits | `max(4G + 8N + 1.2 s, 3G + 11N + 1.8 s)` | 618.7 s (10 min 19 s)  | 851.2 s (14 min 11 s)      | 2486.2 s (41 min 26 s) | 3881.2 s (64 min 41 s) |
| `get_rrset`, `list_rrsets`             | `2G + 6N + 1.2 s`                        | 371.0 s (6 min 11 s)   | 487.2 s (8 min 7 s)        | 1491.5 s (24 min 52 s) | 2305.2 s (38 min 25 s) |
| `list_zones`                           | `G`                                      | 93.4 s (1 min 33 s)    | 151.5 s (2 min 32 s)       | 373.5 s (6 min 14 s)   | 606.0 s (10 min 6 s)   |
| `check`                                | `F + G`                                  | 186.8 s (3 min 7 s)    | 303.0 s (5 min 3 s)        | 466.9 s (7 min 47 s)   | 757.5 s (12 min 38 s)  |
| Tail after a stop, TXT                 | `2G + 7N + 1.2 s`                        | 401.5 s (6 min 42 s)   | 517.7 s (8 min 38 s)       | 1615.3 s (26 min 55 s) | 2487.2 s (41 min 27 s) |
| Tail after a stop, two record edits    | `max(2G + 5N + 0.6 s, G + 8N + 1.2 s)`   | 339.9 s (5 min 40 s)   | 456.1 s (7 min 36 s)       | 1367.0 s (22 min 47 s) | 2122.6 s (35 min 23 s) |

<!-- bounds:nicru:end -->

The other clients have one general formula and no table of their own (section 13.3, decision 137). A
call of `s` steps, each a request with up to `n` attempts (three for a request the transport
repeats, one for a request sent once), is bounded in isolation by
`s × (n × (P + request_timeout) + w)`, with `w` the back-off between attempts (1.875 s for three
attempts; up to 60 s when the provider states waits). The steps are the zone lookup (where it is not
cached), the pages of the read, the writes, a token exchange where one is due (itself a request of
three attempts), and, at an asynchronous provider, the looks at the provider-side operation with the
waits between them (`max_polls` looks, `max_polls − 1` waits of at most `max(interval, 30 s)`). RFC
2136 counts `connect_timeout + request_timeout` per attempt, and its read is two steps when it finds
records: the query and the prerequisite-only UPDATE that tells records at the name from a wildcard's
answer (section 13.4, item 23), a read that is cut in flight. The number of steps depends on the
zone and the records, so `Provider::time_bound` gives no whole-call figure for these clients
(`Unbounded::StepsNotCounted`); a deadline bounds the call.

After a stop without a grace period a call of these clients returns within the attempt in flight
(`T`), except where a settling section follows. `Provider::time_bound` counts each section's
requests as requests the transport repeats, each attempt with every wait the stop does not cut:

| Client        | Requests of the longest section after the attempt in flight | Of them past a grace period | Why                                                                                               |
| ------------- | ----------------------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------------------------- |
| acme-dns      | 1                                                           | 0                           | the store of `add_txt_value`                                                                      |
| Cloudflare    | 6                                                           | 6                           | single-record replacement: delete and create or update, each with a zone lookup and a read        |
| DigitalOcean  | 3                                                           | 3                           | single-record replacement: delete with its read, create or update                                 |
| DNSimple      | 4                                                           | 4                           | single-record replacement: delete and create or update, each with a read or lookup                |
| OVHcloud      | 5                                                           | 4                           | single-record replacement (4), then the closing refresh of every write (1)                        |
| Porkbun       | 4                                                           | 4                           | single-record replacement: delete and create, each with a read                                    |
| reg.ru        | 4                                                           | 4                           | single-record replacement: delete and create, each with its read                                  |
| Timeweb Cloud | 7                                                           | 7                           | single-record replacement: delete at two paths with a read, create with lookup, subdomain, create |
| VK Cloud      | 4                                                           | 4                           | single-record replacement: delete and create, each with a read                                    |
| Yandex 360    | 4                                                           | 4                           | single-record replacement: delete and create, each with a read                                    |

The section applies to the writes (`set_rrset`, `delete_rrset`, `add_txt_value`, `remove_txt_value`,
`update_soa`), the part past the grace period to `set_rrset` and `update_soa`; the other clients
have no settling section. The counts assume at most one record of a single-record type at the name
before the write, as a zone holds; a surplus record the provider kept adds its delete. With a grace
period the bound is `g + T`, or `g` and the part past the grace period when the operation can
replace a single-record type (rule 6 of section 3.9), whichever is longer; `Provider::time_bound`
gives the smaller of that and the bound without a grace period.

Inside a section the stop does not cut (any settling without a grace period, the single-record
replacement past it), an attempt also waits, uncut, at the client's pacing gate (section 5.7) behind
the requests of the client's other calls queued there, and for a token another call is exchanging. A
call sends one request at a time, and under the cap at most `N − 1` other calls of the client run,
so such an attempt costs `a = T + N × I` (deSEC: `min_write_interval_ms`, per domain, of which
`N × I` is an upper bound tight only when every call writes to one domain), and, at a client that
exchanges tokens, also up to `N` exchanges (its own and those of the others queued ahead at the
token cache), each a repeated request paced the same way. Without a cap (`max_concurrent_calls`
`None`, the default) the number of other calls has no bound, and neither have these waits:
`after_stop` is `Unbounded::NoConcurrencyCap` for an operation that can run such a section at a
client that paces or exchanges tokens. Letting the uncut requests pass the queue was considered and
not done: the token exchange such a request may wait for is another call's and queues at the same
gate, so a priority lane would have to reach the token cache too, and cutting these waits would
bring back the name left without its record that rule 6 exists to prevent. Every client but nic.ru
is cancel-safe: an application may as well bound its calls from outside, by a timeout around the
call, and repeat the call later.

### 3.8 Zone identifiers and stale caches

Clients cache the provider's identifier for a zone name for the life of the client. A cached
identifier can go stale when a zone is deleted and created again.

- A "not found" answer to a request that used a cached identifier evicts the entry.
- If that answer cannot tell a missing zone from a missing rrset (the same status for both), the
  client resolves the zone again once and repeats the read before it concludes anything. In
  particular `remove_txt_value` does not return `NotPresent` on the strength of a stale identifier.
- A write goes to the identifier its read was made under, which the read hands to it, and not to
  what the cache holds by then: another operation of the same client can evict the entry and resolve
  the zone again in between, and the write would then change a zone the operation never read. The
  record level works this way in every client, and so do the TXT value operations. Where the value
  layer's calls carry no context from the read to the write (VK Cloud, Cloudflare, Hetzner), an
  operation runs on an operation-scoped object that keeps the read's identifier (VK Cloud: decided
  by the maintainer on 2026-11-24; Cloudflare and Hetzner were brought in line with the rule the
  same day). In the other clients with a cache the read hands the identifier over as its context. No
  client takes the identifier for a write from the cache. A write under an identifier that is gone
  is refused by the provider: a 404 is reported as `Conflict`, any other refusal as it is.
  Cloudflare answers such an identifier `403`; its client follows a `403` to a write with one lookup
  by name and reports `Conflict` when the zone is gone or has another identifier (section 11.3).
  That 404 is documented for some of these calls and assumed for others; each client's `api.rs` says
  which.
- `check` always resolves zones afresh and refreshes the cache.
- `list_zones` caches the identifier of a name only where an operation's lookup of that name would
  find it, by the same rule over the same zones. A name of the listing that several zones carry now,
  or whose zone is now unusable (disabled at Selectel, not active at Cloudflare, read-only at
  Cloud.ru, only private at Yandex Cloud or Google Cloud DNS), loses an identifier cached before. A
  name with a configured identifier (`zone_ids`, `managed_zones`) is decided by that identifier
  alone, as in the lookup: when the lookup refuses it, the name is neither listed nor cached from
  another zone of the folder or project. The listing is the one call besides `check` that sees such
  a change, and an operation after it must not go on with an identifier the listing contradicts. A
  change that neither has seen is found by the provider's answer to the identifier, as above.
- A zone name that resolves to more than one zone is never resolved to "the first one" (decided by
  the maintainer on 2026-11-24, decision 85 of section 13.3). Where a client finds a zone's
  identifier by its name and the credentials see several zones of that name between which the
  client's own rule does not decide, every operation on the name is `Error::Config`, with a text
  that names the situation and, where the client has one, the setting that selects a zone; `check`
  reports the zone as not found with the same text; `list_zones` lists the name once, caches no
  identifier for it and drops one cached before. Several zones are entries that differ in what
  identifies a zone at the provider (the zone's identifier; at nic.ru the service, which with the
  name addresses the zone): an entry that a listing repeats, as a paged listing can while zones are
  created, is one zone. The rules that do decide, the setting that selects, and the clients this
  applies to are in section 11.3. Clients whose API addresses a zone by its name have no such case.

### 3.9 Stopping a call at a safe point

An application ends a call early without dropping it through a `StopSignal` (a signal, an optional
deadline given as a `Duration`, an optional grace period) and the view `Stoppable<'_, P>`, which
implements `Provider` and runs every call of the client under the signal (section 2.6; section 13.3,
decisions 26 and 137). A call is its future and the crate hands no work to another task, so the stop
reaches the code inside a call as the record of applied writes does: the view puts a scope in a
thread-local slot around every poll of the call's future (`src/stop.rs`), and the code that waits,
reads or is about to take a step looks at it. Without a view every check is a no-op.

Terms. The signal has _fired_ once `stop()` was called or the deadline passed; the _fire instant_ is
the earlier of the two. A _write_ is a request whose `Request::changes_state()` is true, or an RFC
2136 UPDATE. A _settling section_ is a region a client enters where an interruption would leave a
state it does not accept at its next call, or half done a change it has committed itself to; the
list is closed (below). A _safe point_ is a place where a call checks the stop and may end: outside
settling sections, the start of the call; every wait the crate makes (the queue of the client's cap
on calls at a time, the per-name lock, nic.ru's zone lock, the pacing gate, the wait for a token,
the back-off and stated waits before a repeat, the waits between two looks at a provider-side
operation, a client's own pauses); every attempt in flight of a request that only reads, which is
abandoned; the check before every attempt of a request in the transport; and the explicit points the
layers place: after the read and before the write (before Cloud.ru's re-read and after it; in
`update_soa`, after its first read), before each delete of a per-record removal, before each step of
a per-record replacement of a type other than a singleton, before the re-run after a conflict (in
`update_soa` too).

Rules:

1. An attempt in flight of a write is never abandoned.
2. Outside settling sections, a fired stop ends the call at its next safe point with
   `Error::Stopped { cause, unsettled: false, detail, maybe_applied }`; the detail is a constant
   that names the point. A wait, or a read in flight, ends as soon as the signal fires: it is raced
   against the signal and the deadline. A wait whose lock was free when the stop had already fired
   is not taken (the stop wins a tie).
3. The check before an attempt makes a write that was stopped before its first attempt certainly
   unsent (`SendError::certainly_unsent`); a stop between two attempts of a write the transport
   repeats keeps the flag of the attempt before.
4. Inside a settling section the stop is not observed: explicit points are no-ops, and waits and
   reads run to their end, except as rule 6 says.
5. A call whose steps all completed returns what it would have returned without the stop, success or
   error. A call that observed a stop returns `Error::Stopped`, whatever error the code between the
   safe point and the end of the call made of it (`stop::conclude` in `Call::observe` holds every
   client to that): its `maybe_applied` is the call's as for any error, its detail the text of the
   error that ended the call when there is one (a settling that failed), else the safe point. A call
   that failed for another reason and was settling that failure when the stop fired returns its own
   error, unless rule 6 cut the settling.
6. With a grace period, once the fire instant plus the grace has passed, code inside a settling
   section starts no new attempt: the check before an attempt returns `Stopped`, a pacing or token
   wait in progress ends, and a client's pauses and repeat loops take their "attempts used up" path
   at once. An attempt in flight then is not abandoned, a read included. Without a grace period
   settling runs to its end. One section is exempt: the replacement of a record of a single-record
   type by a delete and a create (`stop::finishing`): its delete is not started once the grace
   period has passed, but once started, the delete and the create run to their end, so that a stop
   never leaves the name without its CNAME, DNAME or SOA, and their waits at the client's pacing
   gate and for its token are not cut either: they include the client's other calls queued ahead, at
   most `N − 1` under a cap of `N` (section 3.7; `Provider::time_bound` counts them, and is
   unbounded without a cap). At nic.ru the edits then stay staged and the commit is cut like any
   other, which `unsettled` reports; nothing is published half done. A Timeweb Cloud section cut by
   the grace period can leave the subdomain without its record, which a repeat creates. Every wait
   of the crate for another call (the name and zone locks, the pacing gate, the token cache's slot,
   a lookup another call is making) goes through `stop::interruptible`; a conformance scan
   (`every_wait_of_the_crate_is_a_safe_point`) fails on one that does not.
7. `unsettled` is true only when the call returns with changes of its own that the provider holds
   unpublished and neither committed nor discarded: at nic.ru, a mark this call set is still in the
   context; at OVHcloud, a write operation whose closing refresh was cut by the grace period or
   failed, while the client still owes the zone a refresh (the client keeps that per zone, not per
   call, so a refresh still owed for an earlier operation of the same client counts as well). Every
   other client reports false.
8. The cause is `Signal` when the signal was stopped before the deadline passed, else `Deadline`.
9. At nic.ru, a record-level call whose edits were all rolled back with a rollback answered with
   success, with nothing of the `Kept` kind before (a commit, an edit of unknown outcome, a leftover
   settled), says `maybe_applied: false`, for a stop and for every other error (section 11.3), when
   a record listing after the rollback shows the published zone as the call's listing found it
   before its first edit (by the records' identifiers, which the API never reuses). Another writer
   that committed between an edit and the rollback published the edit; the listing shows it, and the
   call says `true`.
10. A call whose first poll finds the stop fired returns `Stopped` and sends nothing; the view
    checks this itself, so it holds for any `P`. Such a call emits no operation event, like a future
    never polled; every other stopped call emits its event with the outcome `stopped`.
11. A view polled inside another view's call observes both: either signal, the earlier deadline, the
    shorter grace period.
12. An implementation of `Provider` outside the crate observes only rule 10.
13. Under `ContextOptions::max_concurrent_calls` (decision 145) every call of a client of the crate
    takes a place under the client's cap in `Call::observe`, the one admission point all clients
    pass, before its work starts, and holds it until the work returns or the future is dropped. The
    wait is FIFO (tokio's fair semaphore) and a safe point: a call stopped there returns `Stopped`
    with `maybe_applied` false, having sent nothing. Order of the waits, outermost first: the cap,
    the per-name lock, nic.ru's zone lock, then the token cache's slot and the pacing gate around
    each request; a call never waits for its place while it holds a lock, and no public call of a
    client makes another observed call, so it never waits for a second place of its own. A
    crate-private trait (`admission::Admitted`) makes every client provide its admission state and
    the timing its bounds are computed from. `AnyProvider` and `Stoppable` take no place of their
    own; an implementation outside the crate is not capped.

Settling sections (the closed list):

| Where                                    | Section                                                                              | Why                                                                                               |
| ---------------------------------------- | ------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------- |
| per-record replacement of a singleton    | the whole step list, after one safe point; from the delete on, past the grace period | a stop between the delete and the create would leave the name without its CNAME, DNAME or SOA     |
| nic.ru TXT create and delete             | from the mark to the end: the edit, the commit or the settling of the edit           | a stop after the mark would leave an unconfirmed mark, and the zone refused                       |
| nic.ru record-level edit                 | the mark and the edit                                                                | the same                                                                                          |
| nic.ru end of a record-level write       | the commit of the complete change, or the rollback of an incomplete one              | settling: publish a complete change, discard an incomplete one                                    |
| nic.ru leftovers of an earlier operation | the commit or rollback, after a safe point                                           | the settling sets a mark before its request                                                       |
| nic.ru `settle_staged`                   | the commit or rollback attempts and the listing after them, after a point            | the error handling of the attempts assumes they ran                                               |
| acme-dns `add_txt_value`                 | from recording the send to recording its outcome, after a safe point                 | the process memory records a send between the two; an unknown outcome must never stand for a stop |
| OVHcloud, end of a write operation       | the closing refresh, on success and on the error path                                | the refresh publishes what the call stored, as it would without the stop                          |
| Timeweb Cloud create at a new subdomain  | from the addition of the subdomain to the record's create, after a point             | the subdomain exists to hold the record                                                           |

OVHcloud's pauses before a record that is not readable yet is read again are safe points; the
refresh a read sends first, when one is owed, is not in a section (a read has no change of its own
to publish). RFC 2136's own transport observes the stop as the HTTP transport does: before each
attempt, in its back-off, and in flight for a query, a zone transfer and an UPDATE of prerequisites
only (that of `check`, and the probe that tells records at a name from a wildcard's answer), which
changes nothing and is cut as a read; an UPDATE that changes the zone is never cut, and as a single
request it needs no section.

What the application may assume after `Error::Stopped` is stated on `Stoppable`: no request of the
call is in flight at the client; `maybe_applied` false means that nothing the call did changed the
provider's state and nothing of it is staged; true means that a prefix of the call's steps was
carried out (per shape: a TXT value may be present; some of the records that held a removed value
deleted; a whole-set write the old set or the new one, at an asynchronous provider perhaps still
being applied; a per-record replacement old values with some new ones or new values with some old
ones, of a singleton the old record or the new one; at nic.ru a prefix of the TXT edits, each
committed on its own); `unsettled` true means that the zone holds changes of this call that are not
published: at nic.ru the next operation in the zone in this process settles them or refuses the zone
(`Rejection::OwnStagedChangesUnknown`), and the application resolves them from its journal with
`settle_staged` in any process; at OVHcloud the client's next operation in the zone refreshes it,
and the next write operation in the zone of any client publishes them. Repeating the call converges
(section 3.2).

The inspector observes the same signal through its view `Within` (`Within::with_stop`,
`Inspector::with_stop`), by the same mechanism (`stop::run_all`, the scope of a call with several
signals): at the start of a call, before each question and while it is in flight, in a discovery,
before each round of a wait and in the pause between rounds, and before each name of a chain. Its
calls only read, so rules 1, 3, 4, 6, 7 and 9 have nothing to act on; a stopped call returns
`InspectorError::Stopped` with what it gathered (section 8.15).

Cost without a view: one thread-local read per wait, per attempt and per explicit point. With a
view: an allocation per call for its scope and per wait for the race.

### 3.10 The SOA of a zone

`get_soa(zone)` reads the fields of the zone's SOA as the provider reports them (`SoaFields`, every
field optional): every field where the SOA is a record, the fields its zone settings carry where the
provider keeps it so. `update_soa(zone, &update)` changes the fields `update` names and nothing else
(section 13.3, decisions 140 and 141). Both run in the shared layer `src/soa.rs` over a private
trait a client implements (`SoaBackend`: `read_soa`, `write_soa`, optionally `check_soa`):

1. The checks before any request: the operation is offered (`Error::Unsupported`), every named field
   is in `Capabilities::soa_fields` (`Error::Unsupported` with `OperationPart::SoaField`), the zone
   is neither the root nor a wildcard, the update names a field, its TTL is one the provider
   accepts, and the client's documented bounds (`Error::InvalidInput`).
2. The lock of the zone's name (section 3.3): an SOA update is serialized with every other write at
   the apex, an apex NS write included. No TXT value operation is involved.
3. The read. When every named field already has its value: `SetOutcome::Unchanged`, nothing written.
   A named serial is compared in serial-number arithmetic (RFC 1982): an equal one is no change of
   that field and is taken out of the update (so a read-modify-write of `get_soa`'s fields does not
   name it at the write), a greater one is written, a smaller one, or one exactly 2^31 away, is
   `Error::InvalidInput` after the read and before any write. Where the update names no serial, what
   happens to it is the provider's (`Capabilities::soa_serial`); the RFC 2136 client sends the
   serial as read plus one, because a server ignores an SOA whose serial is not greater (RFC 2136
   section 3.4.2.2).
4. A safe point of a stop (section 3.9), then the write with the fields as read, the target (the
   fields as read with the named ones changed, and the serial only when it is named) and the update.
   A provider whose request carries every field sends every field as read with the named ones
   changed: whether a field a request omits is reset is not established for the zone-setting
   providers. It sends a serial only when one is named: the lock of the zone's name does not
   serialize the update with writes at other names, which a provider can count as changes of the
   zone, and the serial as read, sent back, would undo the advance they made (the review of the
   core, 2026-12-09). A provider whose request requires a serial says so, with its source. A
   conditional write (Azure `If-Match`, the old SOA in a Google or Yandex Cloud change, an RFC 2136
   prerequisite) is conditional on what was read; at such a provider a write refused as changed runs
   once more from the read, after a safe point, as in the record layer.
5. The read after the write: a named field that does not have its value is `Error::Rejected` with
   `maybe_applied` true and a detail naming the field, so a provider that answers success and keeps
   another value (a plan can make it do that) is found; a field the provider no longer reports is
   `Error::Protocol`, also with `maybe_applied` true. A stop may end this read like any read; the
   call then ends `Stopped` with `maybe_applied` true. Otherwise the result is
   `SetOutcome::Replaced`.

The TTL of the SOA rrset is set as a number; asking for the provider's default is
`Error::InvalidInput` before any request. A read reports it as a record's TTL is reported:
`RrsetTtl::ProviderDefault` where the SOA rrset has no TTL of its own, so an update of a number
compares with that and is written, and the read after the write compares the number. `read_soa` and
`write_soa` call the client's own requests, never a method of `Provider` or of the record layer,
which would wait for the lock of the zone's name or a second permit of the client's cap that the
update already holds.

Repeating an `update_soa` converges: its read finds the fields written and answers `Unchanged`. A
field of `soa_fields_by_plan` that the account's plan does not allow is refused by the provider
(`Error::Rejected` with its code) or found by the read after the write.
