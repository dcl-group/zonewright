# zonewright design: Open points

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

### 13.4 Open points for the maintainer

The maintainer reviewed these points on 2026-11-14. Decided then: the MSRV is 1.99 (item 1); the
inspector stays without iterative resolution from the root (item 5; reversed by the maintainer on
2026-12-06, when discovery from the root was added, section 8.12); Timeweb Cloud writes through the
v2 calls only, and reading through the listing calls that are not deprecated is accepted (item 12);
the reading of hard rule 2 for providers without a conditional write is accepted (item 14); an
explicit proxy setting is added (item 15); a write can request the provider's default TTL where the
provider has one (sections 2.2 and 3.6, `ProviderDefaultTtl`); an rrset that a web resource manages
at Selectel v2 is deleted like any other (section 11.3); `atomic_rrset_write` stays false for
nic.ru, since a replacement there is several requests even though one commit publishes it (section
11.3). Accepted as they stand: the retry rule for non-idempotent requests (item 2), the inspector's
default resolvers (item 4) and its refusal of private addresses by default (item 16), strict
settings keys, and the provider's own published client code as a source of API facts next to its
documentation. The remaining items stay open until a live check or a concrete need settles them.

On 2026-11-24 the maintainer decided on eleven questions that only the live API can answer: the code
stays as it is until the answer has been observed, and each question is recorded here in the words a
live run has to answer, with the code its answer would change. They are items 40 to 44 and the
passages headed "Question of 2026-11-24" in items 18, 34, 35, 37 and 39, and the one of item 31,
which was answered on 2026-12-05. The runs of 2026-12-06 answered items 43 and 44, the question of
item 18, and the Yandex Cloud parts of items 40 and 41; section 12.5 lists the seven that remain.

Status of every point at a glance. The table lists the items by number, which never change; the
status column says which are open.

| Item | Subject                                       | Status         | Provider                     |
| ---- | --------------------------------------------- | -------------- | ---------------------------- |
| 1    | MSRV 1.99                                     | Settled        | -                            |
| 2    | Rate-limit answers to non-idempotent requests | Settled        | -                            |
| 3    | Honest outcomes                               | Settled        | -                            |
| 4    | Default resolvers of the inspector            | Settled        | -                            |
| 5    | Iterative resolution from the root            | Settled        | -                            |
| 6    | TXT character-string boundaries               | Open: decision | -                            |
| 7    | SOA and apex NS not writable                  | Open: decision | -                            |
| 8    | Beget POST for credentials                    | Open: live run | Beget                        |
| 9    | Order of record-level work                    | Settled        | -                            |
| 10   | Trust anchors                                 | Settled        | -                            |
| 11   | Strict settings                               | Settled        | -                            |
| 12   | Timeweb Cloud v2 endpoints                    | Settled        | Timeweb Cloud                |
| 13   | Typed views for more types                    | Open: decision | -                            |
| 14   | Hard rule 2 outside the process               | Settled        | Selectel v2, Beget, Cloud.ru |
| 15   | Proxy                                         | Settled        | -                            |
| 16   | Private name-server addresses                 | Settled        | -                            |
| 17   | Value forms that only a live run shows        | Open: live run | several                      |
| 18   | Timeweb Cloud subdomains                      | Settled        | Timeweb Cloud                |
| 19   | VK Cloud in-place updates                     | Open: live run | VK Cloud                     |
| 20   | Beget record level                            | Open: live run | Beget                        |
| 21   | Types listed but not written                  | Open: live run | several                      |
| 22   | nic.ru staging                                | Settled        | nic.ru                       |
| 23   | RFC 2136 servers                              | Open: decision | RFC 2136                     |
| 24   | reg.ru INVALID_DOMAIN_NAME_FORMAT             | Settled        | reg.ru                       |
| 25   | Default TTL where only the schema speaks      | Open: live run | Hetzner                      |
| 26   | Yandex Cloud TXT without quotes               | Settled        | Yandex Cloud                 |
| 27   | Yandex 360 name form                          | Settled        | Yandex 360                   |
| 28   | Timeweb Cloud names in a subdomain listing    | Settled        | Timeweb Cloud                |
| 29   | Beget answer for a name without records       | Open: live run | Beget                        |
| 30   | reg.ru TXT text alphabet                      | Settled        | reg.ru                       |
| 31   | Live check of the Gcore client                | Settled        | Gcore                        |
| 32   | Live check of the EdgeCenter client           | Open: live run | EdgeCenter                   |
| 33   | Live check of the deSEC client                | Open: live run | deSEC                        |
| 34   | Live check of the DNSimple client             | Open: live run | DNSimple                     |
| 35   | Live check of the Gandi client                | Open: live run | Gandi                        |
| 36   | Live check of the Porkbun client              | Settled        | Porkbun                      |
| 37   | Live check of the OVHcloud client             | Open: live run | OVHcloud                     |
| 38   | Live check of the Google Cloud DNS client     | Open: live run | Google Cloud DNS             |
| 39   | Live check of the Azure DNS client            | Open: live run | Azure DNS                    |
| 40   | Waiting for an asynchronous removal           | Open: live run | several                      |
| 41   | Clock allowance in a signed JWT               | Open: live run | Yandex Cloud, Google Cloud   |
| 42   | Cloud.ru listing filter                       | Open: live run | Cloud.ru                     |
| 43   | reg.ru removal matching                       | Settled        | reg.ru                       |
| 44   | Selectel v2 long TXT strings and duplicates   | Settled        | Selectel v2                  |

#### Open: needs a live run

Only a run against the provider's real API can answer these. Running it is the maintainer's
initiative (`AGENTS.md`).

**8.** **Beget.** The client sends credentials in a POST body so they stay out of URLs and proxy
logs. Whether the API accepts POST for these functions is not confirmed by any source; the reference
client uses GET with credentials in the query string. It needs a live check before the client is
relied on. If POST is not accepted, the choice is between sending the password in a URL and not
supporting the provider; this design would not do the former without the maintainer's decision.

**17.** **Value forms that only a live run shows.** Where the provider's sources are silent, the
clients assume a form and refuse what they cannot send safely: names in listings (trailing dot,
relative names, `@` for the apex) at DigitalOcean, Timeweb Cloud, VK Cloud, Yandex 360 and Yandex
Cloud; names inside values without the trailing dot, read as non-canonical data at Selectel v2 and
Yandex Cloud (section 11.3); the spelling of TXT content in listings at reg.ru (a removal must
repeat it exactly), Cloud.ru, Selectel v2 (unquoted content is non-canonical at both levels) and
Yandex Cloud (how unquoted text with spaces is stored, and whether a value the client writes in
double quotes comes back as written); how escapes inside TXT values are stored at Cloudflare,
Hetzner, Route 53 and Selectel v2. Items 26 to 28 are the cases where the assumed form can make a
client refuse or misread a whole listing. The `live_<id>_record_round_trip` tests exercise the
common forms. Which providers should be run first?

DigitalOcean, live runs of 2026-12-06 (the live tests and two probes of plain requests): settled for
this provider. Names in listings: relative to the domain (`t1.<label>` for a record at
`t1.<label>.<zone>`), `@` for the domain itself; no trailing dot was seen, and the client still
reads one as absolute. Host names in values are stated absolute without the final dot
(`mx.example.net` for an MX record sent with the dot, `www.<zone>` for a CNAME inside the zone,
never relative), and a CAA `issue` value without the dot the API requires on a write. TXT: `data` is
the value itself, stated back as sent and served as its octets, with no quoting of its own:
`two words` is one string; `a"b` and `"two words"`, sent with the quote characters, are served with
them; `café` is served as its octets; 300 octets are served as strings of 255 and 45. Every `data`
with a backslash is refused with `422`, "Data does not support newlines". The client reads and
writes TXT `data` as the value at both levels and refuses a backslash before any request; until then
it wrote plain values only and read `data` beginning with a quote as zone-file text. Not observed,
and refused before any request: an empty value, a control character, a space at either end of a
value.

Cloudflare, live run of 2026-12-06 (a probe of plain requests: each content created, the `content`
of the answer and of a listing afterwards, and what the zone's name server served; and the live
tests of that day): settled for this provider. Content in double quotes is read by zone-file rules,
each quoted string one character-string: `"two words"`, `"semi;colon"`, `"a\"b"` (served as `a"b`),
`"a\\b"` (served as `a\b`), `"caf\195\169"` (served as the two octets) and `"part one" "part two"`
(served as two strings) were stored as sent. The API may rewrite quoted content before it stores it:
`"café"` was stored as `"caf\195\169"` and `"\065BC"` as `"ABC"`, so a value is compared by what it
decodes to and never by its text. Content without double quotes is stored as sent and served as one
string of its text, spaces included (`plain`, `two words`, `semi;colon`, `a"b`, `café`), except that
a backslash in it is lost (`a\b` was served as `ab`). Through the client, a value of 300 octets and
one with a space, `;` and `=` were written, read back equal and served. So the client writes every
TXT value as its canonical text, quoted strings with `\"`, `\\` and `\DDD`, at both levels
(`txt_plain_only` is false), reads quoted content with the parser and unquoted content as the value
itself, and carries unquoted content with a backslash as non-canonical data. Not observed, and still
refused before any write: an empty value, a value with a control octet (below 0x20, or 0x7F), a
value with octets above 0x7E that is not UTF-8 text, and such a value of more than 255 octets, where
a character could be divided between two strings.

Selectel v2, live run of 2026-12-06 (a probe of plain requests, the listing afterwards, and the
zone's name servers): settled for this provider. TXT content must be quoted: `hello`, `two words`
and unquoted UTF-8 text are refused with `422`. Quoted content is listed back byte for byte and
served as the octets it denotes: `"a" "b"` as two strings, `"in\"ner"`, `"back\\slash"`,
`"caf\195\169"`, raw UTF-8 inside the quotes (listed as raw UTF-8), `"v=DKIM1; k=rsa; p=abc"`. So
the API's handling of escapes is established, and the client writes every TXT value as its canonical
text at both levels; a value with `"`, `\` or a byte outside printable ASCII was refused before any
request until then. A name without the trailing dot inside a value is refused with `422` ("Not in
expected format (parsed as '<the same with the dot>')": CNAME `target.example.net` and `www`, MX
`10 mx.example.net`, and NS, SRV and DNAME values), and with the dot it is listed as written and
served absolute. The client keeps reading a name without the dot, and unquoted TXT content, as
non-canonical data: the API was not seen to list either, and whether another interface of the
provider can store one was not observed. A second probe of that day added: `""` is accepted and
served as one empty string; `"a""b"` is refused with `422` ("parsed as '"a" "b"'"); a CAA value with
`\"` inside the quotes (`0 issue "ca.example.net; account=\"x\""`) is accepted, listed as sent and
served, so the client writes CAA values that need an escape as well; an owner name sent with
upper-case letters is stored in lower case. The live test `live_selectel_v2_assumptions` passed on
the same day with TXT values with a quote, a backslash, text outside ASCII and 300 octets written
through `set_rrset` and through the TXT value operations, each served by the name servers. Not
observed: a name that needs an escape, which the client still does not send.

Timeweb Cloud, live run of 2026-12-06 (a probe of plain requests and the zone's name servers): names
in listings are settled. The zone's listing states a TXT record with `data.subdomain` relative to
the zone (`null` at the zone itself) and the zone in `fqdn`; the listing of a name states a record
of another type without `data.subdomain` and with the name in `fqdn`; no trailing dot and no `@`
were seen (item 28). Host names in values are stored and listed as sent, without a trailing dot
(`mx.example.net`, `target.example.net`), and served as absolute names. TXT: the API refused a value
with `"`, with `\` and with text outside ASCII (`400` `validation_error`) and accepted a value with
a space, with `;`, an SPF text and one of 300 characters; `two words` was served as one string. The
second probe of that day showed the rest: the 300 characters were listed as one `value` and served
as two strings of 255 and 45, and a value sent with a space before `lead and trail` and one after it
came back in the create's answer, was listed and was served without them, so the API trims spaces at
the ends. A value with two spaces in a row was accepted and listed as sent in a later probe; what
the name servers serve for it was not observed, so the client goes on refusing it. The client
therefore writes, at both levels, a value of printable ASCII without `"` and `\`, with no space at
either end and no two spaces in a row, of any length, and refuses every other before any request;
`txt_plain_only` is false and the client's own check does the refusing. Not observed: what is served
for two spaces in a row inside a value, and a value longer than 300 characters.

Yandex Cloud, live run of 2026-12-06 (a probe of plain requests, the listing afterwards, and the
zone's name servers): settled for this provider. Names in listings are absolute with the trailing
dot, whatever form the name was sent in; a name sent without the dot is taken as relative to the
zone even when it ends with the zone's name, and one with an uppercase letter is refused, so the
client now sends the absolute lowercase name with the dot and no longer `@` for the apex. A CNAME
target and an MX exchange without the trailing dot (`target.example.net`, `www`,
`10 mx.example.net`) are accepted, listed as sent and served as absolute names, so the client reads
such a value as the canonical absolute name and leaves the provider's text alone (section 11.3). TXT
content is listed as sent, quoted or not, a string over 255 octets split; unquoted text with spaces
is served as one string per word, and a value written in double quotes comes back as written (item
26). The escapes `\"`, `\\` and `\DDD` inside quoted strings are accepted and served as the octets
they denote, while text outside ASCII as such is refused, so the client writes every TXT value as
its canonical text at record level and any value in the TXT value operations (`txt_plain_only` is
false). What that first probe left unobserved is in the next paragraph.

Yandex Cloud, second probe and `live_yandex_cloud_assumptions` of 2026-12-06. The live test passed
with the client as changed above: TXT values with a quote, a backslash, text outside ASCII and a
semicolon, through `set_rrset` and through the value operations, and a TLSA set, each served by both
name servers as written. The probe added: `@` as a record set name is the zone itself, on write and
in `getRecordSet`, which also takes a name without the trailing dot as relative and answers an
uppercase name with `404`; a name outside the zone is `400` (code 9); `@` as a CNAME value is
refused. An SRV target and an HTTPS target without the trailing dot are accepted, listed as sent and
served absolute, so the client reads them as the canonical absolute name too, and SVCB with them
(the same form as HTTPS, not asked itself: an inference). An NS value without the dot is accepted
and listed as sent, but what is served for it was not seen (a delegation is stated in the authority
section, which the probe did not read); NS, PTR and ANAME values without the dot stay non-canonical.
HTTPS `alpn` is stored in the spelling sent, quoted or not, and served the same; the client reads
both as one value. A CAA value with an escaped quote is accepted and served as written, and the
client now sends one; a CAA value with `\` or a byte outside printable ASCII, and a name that needs
an escape, are still not sent. TXT edges are in item 26. Paging: a page smaller than the list comes
with an opaque `nextPageToken`, `pageSize` over 1000 and a token the API did not issue are `400`;
the second page was not read (the probe sent the token with a newline appended), so whether
following the token returns every record set exactly once is not observed.

Yandex Cloud, standard probes and the widened live tests of 2026-12-07.
`live_yandex_cloud_assumptions` wrote every writable type through the client (ANAME, CAA with all
five tags and the flags 0 and 128, MX, PTR, SRV and SVCB among them), with targets outside the zone,
inside it and the zone itself, a wildcard and `_svc._tcp` names, replaced members, changed only the
TTL of a set of each type, and deleted every set: each read back and listed as written and, NS and
ANAME apart, served exactly by both name servers (the slowest removal took about 6 s). TXT: quoted
spaces at the start, at the end and in a row are kept; unquoted spaces only separate strings. TTL:
1, 59 and 604801 are stored and served as sent, a set sent without a TTL gets 0, answers leave out a
TTL of 0, and 2147483648 and -1 are `400` (code 3): the client's range 0 to 2147483647 is the API's.
A deleted zone's identifier is answered like one that never existed, `404` with code 5, by every
method. No rate refusal within 1600 reads in 22 seconds. A name asked before it exists is answered
NXDOMAIN, and the experiment saw a set created right afterwards served at once by both servers.

Yandex 360, live run of 2026-12-06 (the live tests, a probe of plain requests, the listing
afterwards, and the domain's two name servers): settled for this provider, with the edges at the end
left. Names in listings are relative to the domain, `@` for the domain itself (item 27). Names
inside values: a CNAME target and an MX exchange sent with the trailing dot are stored and served as
sent; sent without it (`target.example.net`, `www`) they are stored with a dot appended (`www.`), so
the API takes them as absolute and never lists one without the dot. The client always sent the dot
and still does. TXT: the API takes the text itself and lists it escaped, without quotes around it:
`in"ner` as `in\"ner`, `back\slash` as `back\\slash`, text outside ASCII as `\DDD` for each octet of
its UTF-8, and `two words`, `semi; colon` and `a  b` unchanged; the name servers served each as the
octets that were sent. Spaces at the ends are removed (a text sent with a space before
`lead and trail` and one after it was stored and served as `lead and trail`); a text of 300
characters is refused (`400`); the same text twice at one name is refused (`400`), another text
there is accepted. One listed form is wrong: `"quoted"` is listed as `\"quoted\`, without its last
quote, while the name servers serve it whole. The client therefore writes the value itself at both
levels, decodes the listed form, and refuses before any request what the API changes or cannot state
back: white space at either end, a quote at the end, an empty value, more than 255 octets, a control
character, octets that are not UTF-8; `txt_plain_only` is false. Until then only plain values were
written. Not observed: where between 239 and 300 characters the length limit lies and what it
counts; an empty text; a control character; white space other than a space at the ends; two quotes
at the end of a text; a text that ends with a backslash, which the client sends on the strength of
the backslash inside one. `live_yandex_360_assumptions` passed on the live API on the same day with
the client as changed: TXT values with a quote, a backslash, text outside ASCII and a semicolon,
through `set_rrset` and through the value operations, each served by both name servers as written. A
review then found that a TTL change of a TXT record that stays sent the listed, escaped text back in
the edit, which would store its backslashes as part of the value; the edit now sends the decoded
value, as a create does, and a record whose listed text cannot be decoded is not edited
(`InvalidInput` before any request). The run of the extended live test on 2026-12-06 showed the live
edit taking `text` as a create does: the set read back with its values unchanged and TTL 600, and
the name servers served it so.

reg.ru, live runs of 2026-12-06 (the live tests and a probe of plain calls, the listing afterwards,
and the zone's name servers five minutes later): settled for this provider. The listing returns the
text of a TXT record as it was written, without quotes and without escapes: `abc-def_ghi`,
`two words`, `v=spf1 include:_spf.example.net ~all`, `semi;colon`, `quo"te`, `back\slash` and a text
of 300 letters all came back unchanged, and a removal that repeated the listed content removed the
record. Names inside values are listed absolute, with the trailing dot (item 21); a name in a
listing is relative to the zone, `@` for the apex, in lower case whatever case it was sent in. The
client's reading rule (`Auto`: content that does not start with a quote is the value itself) agrees
with that. A second probe of the same day: a text sent between double quotes (`"quoted"`) is stored
and listed without them, and a text with a backslash is listed as written while the name servers
serve it without the backslash, so the client does not read listed content with a backslash as a
value (item 30). Not observed: content that starts with a quote, which the client still reads as
presentation format and never writes.

**18.** **Timeweb Cloud subdomains.** Does a create at a name that is not yet a subdomain make one,
and does the zone's listing show records of subdomains? If neither, `list_rrsets` can miss such a
record. The client's `PATCH` assumes omitted fields are kept. A live run settles both. Question of
2026-11-24: does `GET /v1/domains/{zone}/dns-records` list the records of the zone's subdomains as
well, and does a record have the same identifier and the same name form there as in the listing of
its subdomain? One record created at a generated name below the zone, then the zone's listing and
that subdomain's listing, answer it. Until then every read asks for the domain, lists the zone and
then lists each subdomain the domain states, because no source says that the zone's listing is
complete (section 11.3). If it is, the listings of the subdomains can go and a read lists the zone
once, whatever the number of its subdomains (`Api::zone_listings` in
`src/providers/timeweb_cloud/api.rs`); `names.rs` decides the name form from all listings of one
operation and changes with it (item 28).

Live runs of 2026-12-06 (the live tests, then a probe of plain requests): answered, with the
questions at the end left. A create does not make a subdomain. At a name whose leftmost label does
not begin with an underscore it is `404` `domain_not_found` until that very name is a subdomain, for
TXT as for A, AAAA and CNAME (`a.<label>` needs its own beside `<label>`); the client adds it with
`POST /v1/domains/{zone}/subdomains/{relative name}` (`201`; `409` `entity_already_exists` for one
that exists) and creates again. At a name whose leftmost label begins with an underscore the create
is `201` without a subdomain, and the name does not become one. The zone's listing holds the TXT
records of every name of the zone and, of the other records of names below it, the SRV records only,
without their names (item 21); the listing of a name holds the other records of exactly that name.
No record was seen in both, so the question about one identifier in two listings does not arise (but
for an SRV record, item 21). The listings of the subdomains therefore stay, and a read of one name
lists that name too, because a record of a type other than TXT at an underscore name is in no other
listing: `list_rrsets` cannot find it (section 11.3). A `PATCH` does not keep an omitted TTL (item
25); its body is the whole object of the type, so the client omits nothing else. The provider puts a
TXT record `v=spf1 include:_spf.timeweb.ru ~all` at every new subdomain, and the client leaves it
there (decided by the maintainer on 2026-12-07, decision 129, section 11.3).

A second probe of the same day asked the name servers 6, 11 and 16 minutes after the last write (at
6 minutes one of the four was still at the old SOA serial; at 16 minutes all four had one serial),
and corrects what an earlier version of this item drew from the first probe, whose look at the name
servers came about five minutes after its writes and was too early: an A and an MX record at a
subdomain were served by all four. What the full wait did show is one record the API accepts and
never publishes: an A record at `_u-<label>`, a name that is no subdomain, was `201`, was in the
listing of its name and was `NXDOMAIN` at all four name servers at every look, while a CNAME at
`_acme-challenge.<label>` and a TXT record at `_t-<label>` (no subdomains either) were served by all
four. The client refuses an A rrset at a name whose leftmost label begins with an underscore before
any request (`InvalidInput`), since the write would report success for a record that never appears;
AAAA, MX and SRV at such names were settled later that day, below. Also seen: the provider's TXT
record is in the zone's listing asked for right after the call that adds the subdomain answered; the
listing of an underscore name that holds a TXT record only is `200` with an empty list; `limit=500`
is accepted; and a wildcard is a name like any other: a create at `*.w.<label>` was `404` until
`*.w.<label>` itself was added as a subdomain (`w.<label>` being one was not enough), the record is
in the listing of the wildcard's own name, the domain's answer states the wildcard among its
subdomains, and the name servers answered `x.w.<label>` with it.

Later probes and the live tests of the same day closed the rest. All five live tests passed on the
rewritten client, `live_timeweb_cloud_assumptions` among them: an SRV rrset created, read back,
updated and deleted; a wildcard created through the client's `%2A` spelling of `*` and served; TXT
values with spaces and of more than 255 octets served. A name that begins with an underscore cannot
be made a subdomain (`400` `bad_subdomain_name`) and needs none, so the client reports a `404` to a
create there as it is. A subdomain that is deleted takes its records with it: its listing is `404`
afterwards, its TXT record is gone from the zone's listing, and a create there is `404` again. A
create and a subdomain call for a domain the account does not hold are `404` (`domain_not_found`,
`entity_not_found`). `PATCH` of a TXT, an MX and a CNAME record with `ttl` is `200`, and the
listings state the new values. An SRV record is updated and deleted through the path of the name its
service belongs to when that name is a subdomain, and deleted through the path of its owner name
when that name begins with an underscore (the other path is `404` there); the client chooses by the
name and tries the other path when a delete is answered "not found".

What the provider accepts and does not publish, all at names that begin with an underscore: an A and
an AAAA record are listed and never served, and the zone goes on being published; an SRV record
whose service belongs to such a name (owner `_sip._tcp._p-<label>.<zone>`) is listed, and while it
exists the name servers take no change of the zone at all: in two runs the SOA serial stood still
and a TXT record created right after it was not served within fifteen minutes, the first time the
serial moved on within five minutes of that record being deleted, after 36 minutes, and the second
time the waiting TXT record was served 360 s after it was deleted. A CNAME and an AAAA record at
underscore names, each tried alone, did not do this; a CNAME, an MX and a TXT record at such names
are served. The client refuses to write the three kinds before any request (`InvalidInput`); it
still reads and deletes one that another writer made, and a zone listing reports such an SRV record
in `skipped` (section 11.3).

Settled. Not covered, by the maintainer's decision not to write at the zone's own name after a probe
removed the provider's implicit SPF text there: in which listing the records other than TXT of the
zone itself are (the client reads the zone's listing for them), and an SRV record at the zone itself
(the client assumes the listing of `<service>.<protocol>.<zone>` states its identifier, as the
listing of an owner name below a subdomain does). `PROVIDERS.md` names both.

**19.** **VK Cloud in-place updates.** The documented update cannot change a TTL or the value of A,
AAAA and SRV records, so the client deletes and creates instead. If a live run shows `PUT` can,
should the client switch to in-place updates? Also unconfirmed: whether names such as
`_acme-challenge` and `*` pass the documented character rules.

**20.** **Beget record level.** A `changeRecords` that omits the A and MX records of a name deletes
them (section 11.3); record-level operations wait for how A and MX are spelled on write, which is
not documented (point 8 comes first: if POST is refused, no call works).

**21.** **Types listed but not written.** Each needs one observed answer to add: the NS value field
at Yandex 360; the value forms of CAA, DS, HTTPS and SVCB at Hetzner; the listing form of CAA,
CNAME, HTTPS, MX, NS and SRV at reg.ru; the SRV fields at Timeweb Cloud; DNAME, HTTPS and SVCB at
Selectel v2. Which of them does a consumer need?

Selectel v2, live runs of 2026-12-06 (two probes of plain requests and the live test
`live_selectel_v2_assumptions`, which passed): settled for this provider, and the client writes the
three types. DNAME `target.example.net.` was accepted, listed and served. HTTPS and SVCB content is
taken only in the API's own spelling, which it names when it refuses another: `1 . alpn="h2"` is
answered `422`, "Not in expected format (parsed as '1 . alpn=h2')". Accepted, listed as sent and
served: `1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1`, `1 svc.example.net. port=443`,
`1 svc.example.net.`, `0 alias.example.net.` (both types), `1 . alpn=h2`,
`1 . ipv6hint=2001:db8::1`, `1 . ipv4hint=192.0.2.1,192.0.2.2`, `1 . mandatory=alpn alpn=h2` and
`1 . alpn=http/1.1,h2`. Refused with the API's spelling in the message: `1 . port=443 alpn=h2` and
`1 . no-default-alpn alpn=h2` (parameters must be in key order), `1 . ech=<base64>` (parsed as
`ech="<base64>"`) and `1 . key65000=abc` (parsed as `key65000="abc"`). The client maps canonical
text to that spelling (section 11.2). Through the client, the live test wrote and read back the
first three forms, the target `.` and alias mode. Written on the spelling the API stated, and then
accepted, read back and served by every name server in the run of the live test that passed
(2026-12-06): `no-default-alpn` after `alpn`, the quoted `ech` value and the quoted `keyNNNNN`
value. Still not written: an `alpn` identifier with a character other than a letter, a digit, `/`
and `.`, a `keyNNNNN` value of anything but letters and digits, and parameters in alias mode. TLSA
was refused with `400`, and the message lists the accepted types: A, AAAA, ALIAS, CAA, CNAME, DNAME,
HTTPS, MX, NS, SOA, SRV, SVCB, SSHFP, TXT.

Timeweb Cloud, live run of 2026-12-06: settled for this provider, and the client writes SRV. The
create takes `service`, `protocol`, `priority`, `port` and `host` through the path of the name the
service belongs to and refuses `weight` (`400`, "property weight should not exist"). The listing
states `data.host`, `data.port`, `data.priority`, `data.service` and `data.protocol` (in upper
case), at the name of the path and, with the same identifier, at `<service>.<protocol>.<name>`; the
zone's own listing states the record as well, with the zone in `fqdn` and so without its name, which
the first probe did not look at and the live run of `live_timeweb_cloud_assumptions` showed by
failing on it (section 11.3 has what the client does with that entry). The name servers served
`_sip._tcp.<label>.<zone>. SRV 10 0 5060 sip.example.net.`. The client writes an SRV rrset at a name
that begins with two labels that each begin with an underscore, only with the weight 0, and reads
the weight as 0 (section 11.3). Not observed: an update of an SRV record (the client sends the
create's object, as the description says), and a service or protocol the API refuses;
`live_timeweb_cloud_assumptions` exercises the update.

Yandex 360, live run of 2026-12-06 (a probe of plain requests, the listing afterwards, and the
domain's name servers): settled for this provider, and the client writes NS. A create of
`{"type":"NS","name":...,"target":"ns.example.net.","ttl":300}` was answered `200` and listed with
`target`; `nsdname` in its place, and no value field, were refused with `400` "target missing". The
same probe showed the other types of the enum: CAA is created with `flag`, `tag` and `value`, the
value without quotes around it, listed the same and served as `0 issue "letsencrypt.org"`, although
the documentation describes the value between quotes, so the client now sends it without them; SRV
with `target`, `port`, `priority` and `weight`, and AAAA, were accepted, listed and served; TLSA was
refused (`400` "invalid type"), and the client offers no type outside the enum. Not observed: an NS
record at the domain itself (the listing held none, and the client does not write there), an NS
target without the trailing dot, what the name servers answer for a delegated name, a CAA value with
a quote or a backslash (the client refuses both), a CAA value sent between quotes, and an edit of a
CAA record, which the client still does not send. `live_yandex_360_assumptions` of the same day
added one refusal: a create of `128 issuewild "ca.example.net; account=zw-live"` was answered `400`
"value invalid", while `0 issue` with a value of letters and dots was accepted; which of the flag,
the tag and the value's `;`, space and `=` the API refuses was not told apart. Settled on 2026-12-07
(a probe of plain requests, one class per record, and `live_yandex_360_assumptions`): the tags
`issue`, `issuewild` and `iodef` and the flags 0, 1 and 128 were accepted, `;` and `=` in a value
were accepted and served as sent; every value with a space was refused, "value invalid", and the
tags `tbs` and `ISSUE`, "tag invalid". A value sent between quotes keeps the quotes as part of it.
An edit of a CAA record with `flag`, `tag` and `value` restated was accepted, and refused without
them ("flag invalid"). The client now refuses other tags and values with a space before any request,
and changes the TTL of a CAA set by edits.

reg.ru, live run of 2026-12-06 (a probe of plain calls, the listing afterwards, and the zone's two
name servers five minutes later): settled for this provider, and the client writes CNAME, MX, NS,
SRV and CAA. Accepted and listed, each record with `"state":"A"`:

- `zone/add_cname` with `subdomain` and `canonical_name`: `content` `target.example.net.`, `prio` 0.
  A target sent without the trailing dot was stored with it.
- `zone/add_mx` with `subdomain`, `mail_server` and `priority`: `content` `mx.example.net.`,
  `prio` 10.
- `zone/add_ns` with `subdomain`, `dns_server` and `record_number`: `content` `ns.example.net.`,
  `prio` the record number.
- `zone/add_srv` with `service` (the whole owner name below the zone, `_sip._tcp.<label>`),
  `priority`, `weight`, `target` and `port`: `content` `20 5060 sip.example.net.` (weight, port,
  target), `prio` 10, and the fields `port` and `weight`.
- `zone/add_caa` with `subdomain`, `flags`, `tag` and `value`: `content`
  `0 issue "letsencrypt.org"`, `prio` 0.

Both name servers served the CNAME, the MX (`10 mx.example.net.`), the SRV
(`10 20 5060 sip.example.net.`) and the CAA record, each with a TTL of 86400; the NS record, a
delegation, was not asked at the name servers. Removal: `zone/remove_record` with `subdomain` and
`record_type` alone removed the CNAME and the CAA record (and TXT and A records) and answered
`RR_NOT_FOUND` for the MX, the NS and the SRV record; with their `content` added it was
`RR_NOT_FOUND` again; with `content` and `priority` (the listed `prio`) each of the three was
removed. The client removes a record by its listed content, and an MX, NS or SRV record by content
and `priority`, and reads the zone after every add and every removal (section 11.3). The removal of
a CNAME and of a CAA record by content, which the probe did not make, was made through the client by
`live_regru_assumptions`, which passed on the same day, as did the delegation written by
`live_regru_probes`. Not observed and not written: the root name as a target, a CAA value with a
quote or a backslash.

HTTPS at reg.ru, a second probe of 2026-12-06: `zone/add_https` with `subdomain`, `priority` 1,
`target` `.` and `value` `alpn=h2` was accepted and listed as
`{"content":". \"alpn=h2\"","prio":1,"rectype":"HTTPS",...}`: the content is `<target> "<value>"`
with the value in double quotes, and the priority is `prio`. `zone/add_svcb` was refused with
`INVALID_ZONE_RECORD_TYPE`. The removal of the HTTPS record was answered `RR_NOT_FOUND` without a
content, with the listed content (without and with `priority` 1), and with `1 . "alpn=h2"` or
`1 . alpn=h2` as the content; it succeeded with the content `. alpn=h2`, the value without the
quotes of the listing, and `priority` 1. What the name servers serve for the record was not asked.
The client therefore reads HTTPS (content of that form as `<prio> <target> <value>` where it parses,
anything else as non-canonical data) and does not write it: writing would rest on one parameter, a
removal on a rule seen once, and the served form is unknown. Open for this provider: a second HTTPS
value, a target other than `.`, and what the name servers answer. Also not observed: an NS record
number of 0 or one used twice at a name (the client numbers from 1 and skips the numbers listed), a
CAA tag other than `issue` and a flag other than 0 (sent as they are).

**22.** **nic.ru staging.** Whether the record listing shows staged or published records, and what
commit and rollback answer on a zone without staged changes, are not documented. Settled by the live
runs and the probes of plain requests of 2026-12-06:

- The record listing shows the staged state. A record staged and never committed was listed with an
  identifier of its own next to the committed records, and the listed zone and the zone in
  `GET /zones` both had `has-changes="true"`.
- A rollback of a zone with staged changes answers 200 `success`; afterwards `has-changes` is
  `false`, the staged record is gone from the listing and the committed records are still there.
- A commit and a rollback of a zone without staged changes each answer 200 `success`, and
  `has-changes` stays `false`.
- A commit can be refused for what is staged. An NS record whose target is a name inside the zone
  without an address record there is accepted when staged and refused at every commit: status `409`,
  a `fail` document, code 4019. The client of that day repeated the commit, left the record staged,
  and every later operation in the zone failed on the same commit until a rollback by hand. The
  client now treats a commit answered with a client-error status and a `fail` document with an error
  code as final, and rolls its own staged changes back (section 11.3); `live_nicru_assumptions`
  passed with that behavior. With an A record at the target's name in the same change the NS record
  is committed. A CNAME to a name inside the zone at which nothing exists is committed too: the
  check is about NS as far as observed.
- A name inside the zone in a record's value is listed relative to the zone, staged and committed
  alike (seen for NS, CNAME and MX); a name outside it is listed absolute. The client reads a name
  without the trailing dot as the absolute name below the zone (section 11.3).

Both questions of the item are answered. Not observed, and not part of the item:

- whether a commit can be refused with a `fail` document under status 200, which the client still
  takes for a failure that may pass (three attempts, `Transient`, the changes left staged for the
  next operation), and which other error codes a refused commit carries;
- whether an AAAA record, a CNAME or a wildcard at the name satisfies the check behind code 4019,
  and whether MX or SRV targets inside the zone are checked;
- the listed form of SRV, PTR and DNAME targets inside the zone (read by the same rule, by
  inference), and how the API states the zone itself as a target (`@` in a value stays non-canonical
  data).

The client still does not compare the staged state with what it staged: it acts on a mark confirmed
by a listing and otherwise refuses the zone until a person commits or rolls back (section 11.3). Now
that the listing's view is known, such a comparison is possible (the listing before the edits, the
identifiers deleted and the records added) and would close the window in which a foreign writer's
edit, staged between the client's read and its commit or rollback, is published or discarded with
the client's own. It is not built.

**25.** **The provider's default TTL where only the schema speaks.** Hetzner: `change_ttl` with
`null` is how the client turns an explicit TTL back into the zone's default; the schema allows
`null` with the description "If not set, the Zone's Default TTL is used", but no sentence says it
resets the TTL and no live run has shown it. If it does not, the provider becomes `ForNewRecords`.
Timeweb Cloud stayed `ForNewRecords` until a live run showed whether a `PATCH` without `ttl` clears
an explicit TTL, which would have made it `Requestable`; the paragraph below records what the run
showed and that the provider is `Absent` (decision 126).

Timeweb Cloud, live runs of 2026-12-06: settled, and with neither of the levels the question was
about. A record created without `ttl` is answered and listed with TTL 600, and a `PATCH` without
`ttl` set 600, from 3600 and again from 120. So the provider's choice is a number it fills in when a
record is written, not a state a record stays in: no listing was seen to state a record without a
TTL, and a set written with the provider's default reads back with the explicit TTL 600, never as
`ProviderDefault`. Section 3.6 asks of every level other than `Absent` that a set which has the
default reads as the default and that the set as read, written back, is `Unchanged`; here that holds
at no such level. With `ForNewRecords`, the earlier level, the first write that asked for the
default succeeded and every repeat was refused after the read, which stated 600; with `Requestable`
every repeat would have sent a `PATCH` per record and reported `Replaced`. The maintainer decided on
`Absent` (decision 126), as for Porkbun: every rrset has an explicit TTL, a request for the
provider's default is refused before any request, the `ttl` setting is a number with the default 600
(a missing key and `null` mean that 600; `"provider_default"` is `Error::Config`), and every create
and update states its TTL. Hetzner's part of this item stays open.

**26.** **Yandex Cloud TXT without quotes.** The provider's page on record types contradicts itself:
its TXT section says the service uses the master-file format, that `;` outside double quotes starts
a comment and that spaces separate strings, while its ANAME section shows unquoted TXT values with
spaces and `;`. The client follows the TXT section at both levels (section 11.2): an unquoted string
with `;`, `(` or `)` is non-canonical data and never a value of the client's, and the value
operations write a value with these characters in double quotes. A live run shows how the API stores
and returns unquoted TXT with spaces or `;` and a quoted `"a;b"`.

Settled by the live run of 2026-12-06 (a probe of plain requests, the listing, and the zone's two
name servers). The API stores and lists `data` exactly as sent, quoted or not, except that it splits
a string of more than 255 octets itself: a quoted string of 300 octets comes back as
`"<255>" "<45>"` and an unquoted word of 300 octets as `<255> <45>`. The name servers serve the
master-file reading, the TXT section's: unquoted `two words` as the two strings `"two" "words"`,
unquoted `v=spf1 include:_spf.example.net ~all` as three strings, unquoted `a;b` as `"a"` only and
`v=DKIM1; k=rsa; p=abc` as `"v=DKIM1"` only (the rest is a comment), unquoted `(paren)` as
`"paren"`, and the quoted `"two words"`, `"a;b"`, `"a" "b"`, `"in\"ner"`, `"back\\slash"` and
`"caf\195\169"` as the strings they denote. Text outside ASCII is refused with `400` (code 3,
"Non-ascii characters in record data are not allowed"), quoted or not, and equal elements in one
`data` with `400` (code 3, "Elements must be unique"). The client's choice is confirmed and kept: it
reads by the master-file rule (unquoted `two words` is the value `twowords`, what the servers
serve), keeps an unquoted string with `;`, `(` or `)` as non-canonical data, since only a fragment
of it is served and three samples do not establish the comment and grouping rules, and writes such
values in double quotes. What changed with the run: the escapes are established, so both levels
write a value of any bytes, bytes outside printable ASCII in the `\DDD` form (section 11.2).

The second probe of the same day added the edges: `""` is served as one empty string; `"a""b"` is
listed as sent and served as the two strings `"a" "b"`, and the client now reads it so (a quoted
string next to an unquoted one without a space was not asked and stays non-canonical); an unquoted
`back\\slash` is served as `back\slash`, the master-file reading of an escape outside quotes that
the client already used; an element of more than 1024 characters is refused (`400`, code 3), which
is the client's own bound; and `same` next to `"same"` is refused with "RecordSet.data cannot have
duplicates", so the API compares values across spellings, which the client never sends twice.
`live_yandex_cloud_assumptions` passed on the live API: values with a quote, a backslash, text
outside ASCII and a semicolon, written at both levels, were served by both name servers as written.

**27.** **Yandex 360 name form.** If the live listing states full names without a trailing dot, the
client cannot tell them from relative names, and every operation on a name and type that has records
is `Error::Protocol` (section 11.3). A live listing that holds a record created with a known
relative name settles the form; if it is the full form, the client needs a decision on how to read
it.

Live runs of 2026-12-06 (the record listing of a delegated domain, and a probe of plain requests):
settled, the form is relative. The listing states every record name relative to the domain and
without a trailing dot (`_xmpp-client._tcp`, `mail._domainkey`, `mail`), and the records at the
domain itself as `@`, for records made in the provider's console and for records created through the
API with a known relative name; a create answers with the name as stored. A name sent with
upper-case letters is stored in lower case; a name sent with a trailing dot is refused (`400`); a
wildcard (`*.w.label`) and a label that begins with an underscore are accepted and served. A name
sent as the full name without the dot (`full.label.example.org` in `example.org`) is accepted and
listed exactly as sent, so by the listing's relative form it is the name below the domain,
`full.label.example.org.example.org.`. The client now reads every name without a trailing dot as
relative, and the refusal with `Error::Protocol`, the skipping of such records in a listing and the
per-listing decision of the form are gone (section 11.3). One thing is left: that last reading was
not confirmed at the name servers (the probe asked them for `full.label.example.org.`, which one
answered with "no such name" while it served the probe's other records and the other with
`SERVFAIL`, and it did not ask for the name below the domain correctly). So a record of another
writer whose stated name ends with the domain's own name is placed below the domain on the strength
of the listing's form alone; if the API meant the full name there, operations on the shorter name
would not see that record. Also not observed: a create with the name `@`, which the record level
sends for the apex because the listing spells it so.

**28.** **Timeweb Cloud names in a subdomain's listing.** The client reads a relative `subdomain` in
the listing of a subdomain as relative to the zone, by the wording of the `v2` schema (section
11.3). A live run settles whether it is relative to the zone or to that subdomain.

Live runs of 2026-12-06 (a zone with some twenty subdomains; the live tests, then a probe of plain
requests): settled. The listing of a name below the zone, also of a name two labels below it and of
one that is no subdomain, states its records without `data.subdomain` and with the name that was
asked in a top-level `fqdn`, a field the listing's schema does not have; the client places each
record at the name it states. A relative `subdomain` occurs in the zone's listing only, beside an
`fqdn` that is the zone, and is relative to the zone (`<label>`, `a.<label>`,
`_acme-challenge.<label>`); the client reads a `data.subdomain` beside such an `fqdn` that way
without looking for other evidence, which is also what the description's `v2` record schema says
("the record's name relative to `fqdn`", as read on 2026-12-06). A relative `subdomain` in the
listing of a name below the zone was not seen in any answer, so the question as asked does not arise
with the live API; the client's reading of that form (relative to the zone, evidence of the other
reading refused) stays for an answer that states one.

The description as read on 2026-12-07 no longer has the wording the client quoted ("only the
subdomain without the main domain"): `data.subdomain` is "the record's name relative to `fqdn`",
absent for the records of `fqdn` itself, and a subdomain's listing states that subdomain in `fqdn`
and no `data.subdomain`. That agrees with both observed shapes, for names two and three labels below
the zone, whether or not the name above them is a subdomain of its own (`v6.<label>` of
`live_timeweb_cloud_probes`, with `<label>` no subdomain). The one shape where the description and
the client's reading would give different owners, a `data.subdomain` beside an `fqdn` other than the
zone, was not seen; since 2026-12-07 the client refuses it (`Protocol`) instead of reading it
relative to the zone.

**29.** **Beget answer for a name without records.** The client accepts a name without records only
when `getData` states `records` as an empty list (an assumption: what an empty PHP array encodes to)
or as an object of placeholders (the DNS page's example). lego's test answer `getData_empty.json`,
for an `_acme-challenge` name, has no `records` key; nothing shows whether it was observed. The
client refuses that answer (`Error::Protocol`, nothing written), because the write that follows
replaces the records of the name and a missing key may be an incomplete answer. If the live API
answers a fresh name that way, adding the first TXT value at a fresh name, the usual DNS-01 case,
fails. One `getData` for a name that holds no records settles the shape; the client then accepts
exactly that shape. Item 8 comes first.

**30.** **reg.ru TXT text alphabet.** The documentation allows only alphanumeric ASCII characters in
the text of a TXT record and names the refusal `TEXT_CONTAINS_INVALID_CHARACTERS`. A DNS-01 value is
base64url text and usually contains `-` or `_`. The client sends such a value as it is and reports
the API's refusal as `Error::InvalidInput`. If the live API enforces the documented alphabet, most
DNS-01 values cannot be added at reg.ru. One add of a value with `-` and `_` settles it.

Live run of 2026-12-06 (a probe of plain calls): settled. The API does not enforce the documented
alphabet. `zone/add_txt` accepted, and the listing returned unchanged, `abc-def_ghi`, a 43-character
base64url text with `-` and `_`, `two words`, `v=spf1 include:_spf.example.net ~all`, `semi;colon`,
`quo"te`, `back\slash` and a text of 300 letters. Both name servers served the first five as written
and the long one as two strings of 255 and 45. A text of Cyrillic letters was refused:
`TEXT_CONTAINS_INVALID_CHARACTERS`. A DNS-01 value is therefore added as it is.

A second probe of the same day asked the name servers about the quote and the backslash. `quo"te`
was listed as written and served as the same text. `back\slash` was listed as written and served as
`backslash`: the backslash is lost on the way to the name servers. `"quoted"`, a text between double
quotes, was stored, listed and served as `quoted`: the quotes around a text are stripped. A text
with a quote at one end only was not tried.

The client's capabilities no longer say `txt_plain_only`: it sends printable ASCII, spaces and `"`
inside the text included, of any length (where `TEXT_TOOLONG` begins was not observed). It refuses
before any request a value with `\` (served as another text), a value that begins or ends with `"`
(the API changes one with a quote at both ends; the one-end cases are refused out of caution), a
value with a space at either end and an empty value (not tried), and anything outside printable
ASCII (`src/providers/regru/txt.rs`). Listed content with a `\` is not read as a value.

The same probe showed that the API answers `success` and stores nothing for a text the name already
holds and for one that differs from a held text only in the case of letters: after `zwprobeab`,
`zwprobeabcd`, `ZWPROBEAB` and `zwprobeab` again at one name, each answered `success`, the listing
held the first two. The client reads the zone after every add; a value that is not listed is an
error (`Error::Rejected` when its case twin is, `Error::Protocol` otherwise), and `set_rrset`
refuses a set that needs such an add before any write.

**31.** **Live check of the Gcore client.** Run by the maintainer on 2026-12-05 against a zone on
the Free plan; `live_gcore_read_only`, `live_gcore_add_and_remove`, `live_gcore_record_round_trip`,
`live_gcore_assumptions`, `live_gcore_probes`, `live_gcore_rate_probe` and `live_gcore_paging`
passed. Observed: a missing rrset and a zone the account does not hold answer 404 (Gcore documents
only 400), and the client reports the zone as `ZoneNotFound`; a PUT replaces the whole record list;
names inside values, a TXT value with a space, and the MX, SRV and CAA forms the client writes read
back equal to what was written; AAAA and NS sets are written and read back; `*` in a path as `%2A`
is accepted; plain rrsets are not taken for dynamic (no non-zero `filter_set_id`, no metadata); a
TTL of 1 is refused with 400 on the Free plan, whose minimum is 120, and reported as `Rejected`, and
a TTL of 2147483647 is stored as written; the zone's name servers served the written TXT and A sets,
the slowest after 4.4 seconds, and stopped serving them at once after the removal. The question of
2026-11-24, whether the API limits the rate of requests: 100 reads in a row (200 requests in 20.7
seconds, about ten a second, without a pause) met no refusal, the bound the maintainer set for this
probe; nothing is added to the client, and a `429` stays with the transport. Paging
(`live_gcore_paging`, 120 sets created for it): a zone of 121 rrsets was listed in 13 requests,
every rrset once, which by the client's end rule means pages of 10 and a `total_amount` that is the
total of the listing; a listing that fits in one page took two requests, the second for the empty
page. Plain requests of 2026-12-06 settled the two questions the run had left: a create of an
existing rrset is answered `409` with `{"error":"rrset is already exists"}`, whatever its value, and
the rrset stays as it was, which the client follows with a read: the rrset found there makes the
result `Error::Conflict` (design section 3.5, `create_rrset`); a refused create after which no rrset
is found stays `Error::Rejected`; the auth word is accepted in any case (`APIKey`, `apikey`,
`APIKEY`, `Apikey`, `ApiKey`), and `Bearer` with the same token is `401`. The maintainer moved Gcore
to "Verified against the live API" on 2026-12-06. Not covered by decision of the maintainer: writes
to disabled or secondary zones, and rrsets with pickers, filters or metadata.

Plain requests of 2026-12-07 (a create of a TXT rrset with TTL 120 and one string, the `content` a
read listed, what the zone's name server served) settled how the API treats a TXT string, which the
client had left to plain values: spaces (inside, doubled, at the ends), `;` and a bare `"` are
stored and served as sent; a backslash is an escape character (`a\b` served as `ab`, `a\\b` as
`a\b`, `a\"b` as `a"b`, `x\;y` as `x;y`, `\065BC` as `ABC`, `caf\195\169` and raw `café` as the
octets of `café`, `tab\009end` with a tab), and the listing states the string exactly as sent; a
string that begins and ends with `"` loses that pair (`"quoted words"` listed and served as
`quoted words`, `"part one" "part two"` as the one string `part one" "part two`, a lone `"` as the
empty string), while `\"quoted words\"` is served with its quotes; 300 octets are listed whole and
served as strings of at most 255; two strings in one `content` are refused with `400`; a TTL below
120 is refused on the Free plan as before. The Gcore client now writes any TXT value but an empty
one, one with a NUL octet and one that is not UTF-8, with `\` and `"` escaped and control octets as
`\DDD` (on the one observation of `\009`), at both levels (`src/providers/gcore_shared/content.rs`).
`live_gcore_assumptions`, rewritten on 2026-12-07 to the procedure of `TESTING_PROVIDERS.md` and not
run yet, writes such values through the client and checks them at the name servers, with every
writable type, replacements, TTL changes, refusals, concurrent value operations and deletes, each
asked at the name servers.

The runs of 2026-12-07 (the five tests in the form of `TESTING_PROVIDERS.md`, the paging and rate
probes, and plain requests for the literal forms, the TTL bounds and an unknown zone) passed but for
one step: the API holds no SOA rrset (a read of the apex SOA was answered `404`, and the listing
held the apex NS rrset alone), so SOA was taken out of Gcore's record types. Also observed: names in
`content` are stored and listed exactly as sent (letter case, with or without the trailing dot) and
served absolute, with their case; an AAAA address is stored as sent (`2001:DB8::2`); records are
listed in the order sent; an rrset written without `ttl`, or with `ttl` 0, gets 600 (the spec says
300); TTL 1 and 119 are refused on the Free plan, 120, 121 and 2147483647 are stored and served,
2147483648 is refused with the stated range 1 to 2147483647; a zone the account does not hold is
`404` for the zone, an rrset in it and its listing; two creates of one rrset at once give `Created`
and `Conflict` (the second `POST` answered `409`), two deletes at once both `Deleted`; the name
servers served every write within 4.5 seconds, and a name asked for before it existed was served at
once after its create. The client and the mock follow these observations.

**32.** **Live check of the EdgeCenter client.** `live_edgecenter_assumptions` (ignored) is the run.
The assumptions are those of item 31, with these of its own: the shape of the zone answer (wrapped
or flat). The `409` the EdgeCenter specification lists for a create, without a meaning, is followed
by a read like any refusal of a create: what does it answer when the rrset exists, and when
something else is wrong? Whether a TXT value with a space inside is stored as one string as written
at record level (`set_rrset`), as it is at Gcore by its record guide; no source shows a space for
EdgeCenter, and the client assumes it (`src/providers/gcore_shared/content.rs`). If it is not, the
record-level write refuses such a value for EdgeCenter. The escapes Gcore's API was observed to take
in a TXT string (item 31, 2026-12-07) are not assumed here: the EdgeCenter client keeps to plain
strings until its own API is observed.

**33.** **Live check of the deSEC client.** `desec_live_assumptions` (ignored; environment
`ZONEWRIGHT_LIVE_DESEC_*`; it paces writes 4.1 s apart, about 40 writes, run it at most once an
hour) is the run. Settled by it: the content form of CAA, DNAME, HTTPS, PTR, SRV, SSHFP and SVCB,
for which only the general presentation-format rule is documented (the API's canonical text must
read back equal to the crate's; HTTPS and SVCB parameter spelling and long hex are the likeliest to
differ; the mock canonicalizes only A, AAAA, names, MX, SRV, CAA and TXT); TXT values with a space,
`"`, `\`, non-ASCII bytes and over 255 octets; a wildcard subname percent-encoded in a path; a
refused create of an existing rrset as `400`; and, with a scoped token, that a policy-restricted
token can list domains. Not covered by any step: what a `PATCH` of a missing rrset answers (`404`
assumed, taken as `Conflict`; a manual request settles it), the answers to an invalid token and to
an `allowed_subnets` violation. Whether the 64,000 limit on the JSON-encoded records counts
characters or bytes, and how the server encodes the list (separators, escapes of non-ASCII content):
the client counts the characters of the compact encoding it sends, which for a value it adds is also
the byte count, so the question bears only on kept records that came back with non-ASCII content
(`check_size` in `src/providers/desec/rrset.rs`).

**34.** **Live check of the DNSimple client.** `dnsimple_live_assumptions` (ignored) is the run.
Settled by it: the TTL range 60 to 259200, both bounds from the web editor (the API documents only a
minimum of 0; the test writes 60); that `per_page=100` is accepted on `/zones` and
`/zones/:zone/records`; that `total_entries` counts the items under the `type` filter; host names in
`content` as absolute names, written without the dot; TXT `content` as answered; SRV `content` as
`<weight> <port> <target>` and CAA `content` as `flags tag "value"` (dns-update and the support
article); that a record created without `regions` answers `["global"]` or `[]`; that a PATCH with
only `ttl` or only `content` keeps the other members. Not covered: the `404` answers of update and
delete, and the status a scoped token without write permission gets; whether a scoped token can call
`whoami`; records of a secondary or inactive zone; the quota answer (`X-RateLimit-Reset`, no
`Retry-After`; it needs 2400 requests in an hour). Question of 2026-11-24: how does the `name`
filter of the record listing match? Three things are not documented: whether it is exact (next to it
stands `name_like`), whether it regards letter case, and what selects the apex, whose name is `""`.
Records at the apex, at a name, at a name that has it as a prefix and at one in another case, listed
with the filter, answer it. Until then every read lists all records of the type in the zone and
matches the name itself (section 11.3), so its cost grows with the zone. A filter that is exact for
every name, or for every name but the apex, lets a read of one name ask for that name
(`Api::records` in `src/providers/dnsimple/api.rs`); the comparison on the client's side stays.

**35.** **Live check of the Gandi client.** `gandi_live_assumptions` (ignored;
`ZONEWRIGHT_LIVE_GANDI_PREFIX`) is the run. Settled by it: a `PATCH` with `rrset_ttl` set to the
rrset's TTL leaves it so and answers `200` with the rrset, and removing the last value answers `204`
and leaves no rrset; `404` for a domain that is not the account's (not 403); names in MX, NS and SRV
values come back with the trailing dot (the single-rrset example shows one without it: if the API
strips it, every such value reads as non-canonical); a quoted TXT value with a space is returned as
written; `*` in a path (`%2A`) addresses a wildcard owner; the default page size, the meaning of
`Total-Count` and an empty page past the last; a create racing another create gives `Created`,
`Replaced` or `Conflict`, never `Rejected`. Not covered: whether record routes need `sharing_id` for
another organization's domain, which token scopes are needed, the status of a refused body and of
rate limiting, what the `PATCH` does with a duplicate add or an absent remove (the client fails
safely under each reading the mock offers). Question of 2026-11-24, on the first of these: with the
token of a user who is a member of another organization, do `GET /domains/{fqdn}` and the record
routes below it answer for a domain of that organization without `sharing_id`, and with which status
if they do not? The client sends `sharing_id` on the domain listing only, since the reference
documents it for no other route (section 11.3). If the other routes need it, a domain that
`list_zones` shows with the setting cannot be reached by `check` or by any read or write, and the
setting has to travel on those requests too (`src/providers/gandi/api.rs`).

**36.** **Live check of the Porkbun client.** `live_porkbun_assumptions` (ignored; called
`porkbun_live_assumptions` until 2026-12-07) is the run. Settled by it: the `GET` reads take the
keys as the headers `X-API-Key` and `X-Secret-API-Key` and `/ping` answers `credentialsValid: true`;
`/dns/retrieve` states names fully qualified, for the apex and for a wildcard as well; the `content`
forms the client writes read back as written (host names without the dot, SRV `weight port target`,
CAA `flags tag "value"`, TLSA `usage selector matching hex`, TXT the value itself, since 2026-12-07
quoted strings with escapes; CAA and TLSA rest on dns-update's code alone); a TTL of 600 is accepted
and an edit of the whole record with a new `ttl` changes only the TTL; a delete of a record already
gone is answered `INVALID_RECORD_ID`. The run of 2026-12-06 passed, with the other three live tests;
the TXT values and every rrset the run wrote were then asked at the zone's four name servers, which
served them as written within six seconds. A probe of plain requests on the same day settled the TTL
bounds: a create without `ttl` or with 0 is listed with 600; 599, 300 and 60 are stored as sent and
1 is stored as 60, so a TTL below that account's minimum (60, not the documented 600) is raised, not
refused; 86400 is stored as sent, and 86401 and everything larger is refused with 400 and
`CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`. The client keeps the documented minimum of
600, because a raised TTL would read back different from the one written, and takes 86400 as the
maximum (it was 2147483647). Not covered: an account whose minimum is 600, and that only the last
page of `/domain/listAll` holds fewer than 1000 domains (the account holds five). A probe of plain
requests on 2026-12-07 settled the TXT content forms (`records.rs`, "TXT content"; section 11.3);
the client now writes every TXT value as quoted strings with escapes. On the same day the live tests
were brought to the standard procedure (`TESTING_PROVIDERS.md`): the new
`live_porkbun_record_round_trip`, and `live_porkbun_assumptions` with every writable type (AAAA and
NS added), two-member sets, targets inside and outside the zone and the zone itself, a TTL change of
every type, replacements, the refusals, TXT value operations on a record-level set and by two
clients at once, deletes, every write and removal asked at the name servers, and a negative-answer
experiment. Their runs of 2026-12-07: the round trip passed; the assumptions test met every step but
two, and fifty questions to the name servers were answered as written within 11 seconds. The two
steps settled what the documentation says otherwise: a create of a record that exists is refused
with `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, not `DUPLICATE_RECORD`, which the
client now confirms by a read like the documented code; and the NS set the API lists at the apex
(`<city>.porkbun.com.`) is not the one the name servers serve (`<city>.ns.porkbun.com.`), now an
observation the test prints. `live_porkbun_probes` stopped at a create answered 503 with the HTML
page of the provider's proxy; a probe of plain requests showed that answer to be the rate limit (8
requests in about 2 seconds, no stated wait), which the client now treats as one. The negative
answer of a name asked for before its create did not delay it: the name and a wildcard next to it
were served 5 seconds after the create. Both failed tests are to be run again on the fixed code. A
probe of the same day sent three series of 60 pings one after another, about one a second, and all
were accepted; the client now spaces its requests by `min_request_interval_ms`, 1000 ms by default.

**37.** **Live check of the OVHcloud client.** `ovh_live_assumptions` (ignored) is the run, on a
zone with nothing staged (every operation refreshes the zone and so publishes whatever else is
staged); the consumer key needs GET, POST, PUT and DELETE on `/domain/zone/*` (inferred from the
endpoints; lego names only POST and DELETE). Settled by it: the host `api.eu.ovhcloud.com` serves
`/domain/zone` (the CA and US hosts are not checked); the signature over the URL as sent, with the
percent-encoded query, is accepted; the `subDomain` filter never leaves out a record whose name
equals it (names with `_` and `*` included) and the `fieldType` filter matches the type; `subDomain`
of a record is answered relative to the zone, and the apex form (`""` or `null`) reads as the apex
(a value of its own added to and removed from the apex TXT set); TXT `target` quoted or as the value
reads the same; host names in `target` are absolute, written with the dot; CAA as
`0 issue "letsencrypt.org"` and TLSA as `3 1 1 <hex>` are accepted and read back equal; TTL 60 and
86400 (the client's bounds) are accepted and a PUT with `target`, `ttl` and `subDomain` changes the
TTL; a refresh of a zone without staged changes succeeds; an add repeated at once finds the value
(no listing lag after a create). Not covered: that a refresh sent after the answer to a record write
publishes that write (lego and the Terraform provider assume the same), and whether a write that
timed out can still be applied after a later refresh; that the record endpoints report the staged
state (everything rests on it; a lookup at the zone's name servers is outside the test); what `ttl`
`0` and `null` mean on read and the served TTL of a record created with `0` or without `ttl` next to
such records; whether a PUT without `ttl` leaves the TTL; whether SPF, DKIM and DMARC records are
served as TXT; the status and `class` of an unknown zone and of the signature, key and timestamp
failures; how long a refreshed zone takes to be served (60 s assumed); when a new record becomes
readable (the client waits 7 s at most with the default `read_retry_ms`). Question of 2026-11-24, on
the timestamp failure: how far may `X-Ovh-Timestamp` differ from the server's clock before a request
is refused, and which status and `class` does that refusal carry? A request signed with a timestamp
set back by a growing number of seconds answers both; no public operation sends one, so it is a test
inside the crate (section 12.5). The client signs with a reading of `/auth/time` carried forward by
a monotonic clock and reads the server's clock again after an hour (section 11.3); where that clock
does not count the time a host was suspended, the timestamp lags by that time until the next
reading, and no refusal brings the reading forward because none is known to name the timestamp. The
answer decides whether a refusal with that `class` makes the client read the clock again, and
whether an hour is short enough (`ensure_clock` and `CLOCK_MAX_AGE` in `src/providers/ovh/api.rs`).

**38.** **Live check of the Google Cloud DNS client.** `google_cloud_live_assumptions`, the two
`live_google_cloud_*` tests in `tests/google_cloud.rs` and `live_google_cloud_change_semantics` (in
the crate, `src/providers/google_cloud/live.rs`) are the run, all ignored. The last calls
`changes.create` directly and decides the questions the guarantees rest on: a deletion that differs
from the stored rrset (its TTL) is refused and the rrset is unchanged; an addition of an rrset that
exists is refused and the rrset is unchanged (if it is accepted, the test fails, and a create at
Google is read-then-write for rrsets created between the read and the write); a change with a valid
addition and a deletion that matches nothing is refused as a whole. It prints the status and the
reason of each refusal. Also settled: a missing managed zone is answered `404` by `managedZones.get`
(and by `rrsets.list`, which is not probed live); `rrsets.list` with `name` and `type` answers a
missing rrset with an empty list; a resource quota is `quotaExceeded` and a request rate carries
another reason (not probed; seen only if the run meets a quota); `changes.create` answers `pending`
or `done` and `changes.get` answers it by `id`; a plain TXT value written quoted reads back to the
same value, also with spaces and 300 characters; a managed zone without `visibility` is public
unless it has `privateVisibilityConfig` (lego's reading); TTL range 1 to 2147483647 (not probed
beyond 120). Not live steps: the conservative refusals (values needing backslash escapes, TXT rrdata
over 1000 characters, rrsets with `signatureRrdatas`, zones with forwarding, peering, reverse-lookup
or service-directory configuration, a change with an unknown status). One more question for the run:
which body does a refusal carry? The client reads the provider's reason from
`error.errors[0].reason` after google-api-go-client (`error_code` in
`src/providers/google_cloud/api.rs`), and the mock answers that shape
(`dev/mock/src/google_cloud.rs` lists it among the answers it invents); no live body has been seen.
Without such an array a `quotaExceeded` answer would be classified as a rate limit instead of a
refusal and the provider code would be absent; nothing is written either way, since every refusal is
followed by a read.

**39.** **Live check of the Azure DNS client.** Two ignored tests are the run:
`azure_dns_live_assumptions` (public API) and `azure_dns_live_conditions_are_enforced` (inside the
crate: a `PUT` and a `DELETE` with a stale etag and a create with `If-None-Match: *` over an
existing set must each be refused and change nothing; it records the status and code of the
refusal). Settled by them: the scope `https://management.azure.com//.default` is accepted for the
client credentials grant; `GET` of a missing record set is `404` (lego relies on it) and of a zone
the resource group does not hold is `404` (not documented); a space in a TXT string stands for
itself, and 300 octets split into 255 and 45 read back as one value; names in CNAME, MX, SRV, NS and
PTR records written without the trailing dot read back as the same absolute names, and CAA values
round-trip; a wildcard name percent-encoded in a path is decoded; `If-Match` with the etag as
returned and `If-None-Match: *` are enforced on `PUT`, and `If-Match` on `DELETE` (the conditions
test; two clients adding values to one name at once never lose a value either); the listing of a
zone holds every set created; the status and code of a failed condition are recorded (the client
does not depend on them). Not covered: whether a `nextLink`'s `$skipToken` works with the client's
own path and `api-version` (needs a zone with over 100 record sets or a resource group with over 100
zones); whether the service returns TXT strings with RFC 1035 escapes it applied on write; whether a
record set can have an empty record list; national clouds (the China identity host is
`login.partner.microsoftonline.cn` on the national-cloud page and `login.chinacloudapi.cn` in the Go
SDK, and the scope for the US Government and China Resource Manager is not stated; both are
settings, `login_url` and `scope`). Question of 2026-11-24: which `error.code` does the `404` to
`GET …/{zone}/{type}/{name}` carry when the zone does not exist, and which when the zone exists and
the record set does not? The body of each of the two answers settles it; the public API does not
show the body of a `404` that the client reads as "no record set", so the two are requested inside
the crate or by hand. The client reads only the status, which is the same for both, so every read
that finds no record set is followed by a read of the zone (section 11.3): two requests where one
would do, as for the first TXT value added at a name. If the codes differ, the read of the zone can
be left out where the code proves that the zone exists (`Api::record_set` in
`src/providers/azure_dns/api.rs` and `read_record_set` in `rrset.rs`); that read is also what
answers a zone that is not public as not found.

**40.** **Waiting for an asynchronous removal.** Hetzner, Route 53, Google Cloud DNS, Yandex Cloud
and Cloud.ru complete a write through an operation the client polls, and the client waits for every
write, the removal of a TXT value and the delete of an rrset included, while it holds the lock of
the name (section 3.7). After a DNS-01 validation the application has no use for that wait, and at
Route 53 it lasts until the change has reached every name server (`INSYNC`). Whether a removal may
return as soon as the provider accepted it depends on what the API shows in the meantime, which no
source states (for Google Cloud DNS the client's own documentation records that it is not
documented). The question, for each of the five: while a change that removes a value is still
pending, does a read of the rrset through the API show the state before the change or after it; and
does a removal the API accepted ever end in an error? A removal followed by a read of the rrset at
once and at every look until the operation is done, with each answer noted, settles it. If a read
shows the new state from the moment of acceptance and an accepted removal does not fail, the wait
can be left out for removals: the waits in `src/providers/route53/api.rs`, `hetzner/api.rs`,
`google_cloud/api.rs`, `yandex_cloud/api.rs` and `cloud_ru/api.rs`, and the sentence of section 3.7
that an operation returns only after the provider-side operation is done. If a read shows the old
state, the wait stays: an add that follows the removal would find the removed value and answer
`AlreadyPresent`.

Yandex Cloud, live run of 2026-12-06: settled for this provider. Every `updateRecordSets` was
answered with `"done": true` in the response to the request itself. After a change that removed one
of two values and after the removal of a whole record set, six reads of the record set in a row,
without a pause, showed the new state each time (one value; `404`), and the Operation API stated the
same operation done each time. No pending state is observable, so the question does not arise there:
the wait costs no request, because the client takes an operation that is done in the answer to the
write as the outcome and asks the Operation API only for one that is not (`Api::finish` in
`src/providers/yandex_cloud/api.rs`). The polling stays for the unfinished operation the API
documents and the run never showed. The item stays open for Hetzner, Route 53, Google Cloud DNS and
Cloud.ru.

**41.** **Clock allowance in a signed JWT.** Yandex Cloud and Google Cloud DNS exchange a JWT that
the client signs for an access token. Its `iat` is the host's current time and its `exp` is `iat`
plus 3300 seconds, five minutes inside the hour both services document as the longest lifetime
(decision 102; until 0.3.0 it was the full hour). On a host whose clock runs ahead of the service's,
`iat` lies in the service's future. The question: does the identity service (`POST /iam/v1/tokens`
at Yandex Cloud, the token endpoint at Google) accept a JWT whose `iat` is a few seconds ahead of
its clock, and one whose `iat` is a minute ahead, and what does it answer when it refuses? No public
operation sends such a JWT, so the run is a test inside the crate, like the two of section 12.5. If
such a JWT is refused, the clients need an allowance for `iat` too: `iat` set back while `exp` stays
within 3600 seconds of it (`Signer::jwt` in `src/providers/yandex_cloud/api.rs` and
`src/providers/google_cloud/api.rs`). No refusal has been observed, and setting `iat` back changes
what the services are sent, so nothing changes before one is.

Yandex Cloud, live run of 2026-12-06: settled for this provider. `POST /iam/v1/tokens` accepted a
JWT whose `iat` was 5, 30, 60, 300 and 900 seconds ahead of the host's clock and 60, 300 and 3000
seconds behind it, each with `exp = iat + 3300`; with `iat` at the host's clock it accepted
`exp = iat + 3600` and refused `exp = iat + 3660` with `401`, code 16, "JWT should not be valid for
longer than PT1H". How far the host's clock was from the service's was not measured. No allowance
for `iat` is needed, and `Signer::jwt` in `src/providers/yandex_cloud/api.rs` keeps `iat` at the
host's time and the lifetime of 3300 seconds; the observation is recorded there. The item stays open
for Google Cloud DNS.

**42.** **Cloud.ru listing filter.** The zone listing (`GET /v1/publicZonesSole`) takes a `filter`
parameter, a CEL expression whose syntax for this API is not documented, so the client does not send
it; for the record listing (`GET /v1/publicRecordsSole`) the client knows no selection but the
required `publicZoneId`. Every read of a name therefore lists all records of the zone, and every
write does so twice, because the design reads the record again immediately before a write (section
3.5). The question: which expression selects the zone of one name; does the record listing take a
`filter` as well, and which expression then selects the records of one name and type; does a filter
match exactly; and what does the API answer to an expression it cannot read (an error, or the
unfiltered listing)? Until the syntax has been observed the cost stays, and it grows with the zone
(`PROVIDERS.md`). With it, `Api::zones` and `Api::records` in `src/providers/cloud_ru/api.rs` send
the filter; the check that every listed record belongs to the zone asked for, and the comparison of
name and type on the client's side, stay.

**43.** **reg.ru removal matching.** A removal sends `zone/remove_record` with the `content` the
listing returned, and then reads the zone again to see that this record is gone. The documentation
says only that without `content` every record of the type at the name is marked for deletion (9.18);
it does not say how a given `content` is compared. The question: does `zone/remove_record` remove
only the records whose content equals the given text, or also records that match it more loosely (a
content it is a part of, one that differs in letter case or in white space around it)? Two TXT
records at one generated name, the content of one a beginning of the other's, and a third that
differs from the first in case only; one removal of the first; then the listing. If the match is
exact, nothing changes. If it is looser, a removal can take another writer's value with it, and the
client needs a check, after the removal, that the other records read before are still listed, or a
refusal before it when a record at the name would match as well (`delete` in
`src/providers/regru/txt.rs` and the removal in `records.rs`); which of the two depends on the rule
observed. Such a check can only report the loss, not prevent it, and fails falsely when another
writer removes its own value at that moment, so it is not added on a guess.

Live run of 2026-12-06 (a probe of plain calls): settled. With the TXT records `zwprobeab` and
`zwprobeabcd` at one name, `zone/remove_record` with `record_type` `TXT` and `content` `zwprobeab`
removed that record and left `zwprobeabcd`: a content that is the beginning of another's does not
match it. Whether the comparison ignores the case of letters could not be observed, because the API
never stored the upper-case twin (item 30): its add was answered `success` and the listing did not
hold it. For the same reason two TXT records that differ only in case cannot exist at one name
through the API, so a removal has no such neighbor to take along. White space around a content was
not tried; the client sends no value with a space at either end. A removal that matches nothing is
answered `RR_NOT_FOUND`; the client takes neither that nor `success` as proof and reads the zone
after the removal. Because the match was observed for the prefix case alone, that read also looks
for the other records of the name and type that were listed before the removal: one that is missing
is `Error::Protocol` with `maybe_applied`, "the provider removed more than the record named, or
another writer removed it at the same moment". The check costs no request. It reports a loss without
preventing or attributing it, and the false alarm named above, another writer removing its own
record at that moment, is accepted; the repeat starts from the zone as it is. A removal content of
nothing but white space and double quotes is refused before any request, since the API strips quotes
around a TXT text when it stores one (item 30) and might take such a content as none, which removes
every record of the type at the name; that was not tried.

**44.** **Selectel v2 long TXT strings and duplicates.** The client writes a TXT value longer than
255 octets as several quoted strings of at most 255 octets each in one record's `content`, and an
rrset it is given holds each value once, so it does not write one content twice. The mock accepts a
single quoted string of any length and equal contents in one write, so it would not notice a client
that stopped doing either; making it refuse them would be an answer nobody has seen the API give.
The question: what does the API answer to a create or an update whose TXT `content` is one quoted
string of more than 255 octets, and to one whose `records` hold the same content twice: a refusal
(with which status and text), or success, and what does the rrset then read back as? The answer goes
into the mock as observed behavior (`validate_records` in `dev/mock/src/selectel_v2.rs`); the client
changes only if the answer contradicts what it does today.

Live run of 2026-12-06: settled. One quoted string of 300 octets is accepted by a create (`200`) and
by an update (`204`), is listed back as one string, and is served by the name servers as two strings
of 255 and 45 octets. The split form the client writes, `"<255>" "<45>"`, is accepted, listed as
written and served the same. Two equal contents in one `records` list are refused with `422`
`bad_request`, "Duplicate record in RRset <name> IN TXT with content ...", by a create and by an
update, and nothing is written. The mock answers so (`validate_records`). The client's writes did
not need a change. Its read already took a single long string for the value it would write split,
and a test now holds that (`selectel_v2_foreign_txt_spellings_equal_the_canonical_value`,
`selectel_v2_equal_contents_are_never_sent`). A second probe of that day: two equal A records are
refused with the same text, so the check is not one of TXT; and it compares the text of contents,
not their value, since an rrset with the records `"ab"` and `"a" "b"` was accepted and both are
served. The client reads such an rrset as the value once, writes both records back when it keeps the
value and drops both when it removes or replaces it
(`selectel_v2_one_value_stored_in_two_spellings`).

#### Open: needs the maintainer's decision

Questions of policy or scope. Item 23 also lacks a run against a server implementation.

**6.** **TXT character-string boundaries are not preserved.** Records whose meaning depends on the
boundaries (DNS-SD attribute lists) cannot be written faithfully through this crate.

**7.** **SOA and apex NS are not writable** (section 3.4). Say if a consumer needs either.

**13.** **Typed views for more record types** (SSHFP, SOA) exist as canonical forms only. Typed
structs are added on request.

**23.** **RFC 2136 servers.** The messages and the TSIG computation are verified against the mock,
and the mock is cross-checked against BIND's `nsupdate` and `dig` (9.10.6, on 2026-11-15) by ignored
tests in `tests/rfc2136_interop.rs`, which need those tools and touch loopback only: updates,
prerequisites, TSIG refusals and the TXT forms agree in both directions. The cross-check found three
defects, all in the mock (compressed names in request RDATA, no SOA in negative answers, no UDP) and
none in the client. No server implementation (BIND's `named`, Knot, PowerDNS) has been tried. How a
server implementation signs a BADTIME answer has not been observed; the client accepts it only when
its MAC verifies against the request MAC (RFC 8945 section 5.2.3). A synthesized wildcard answer at
a name that does not exist looks like a value there, so an add can report `AlreadyPresent` wrongly;
without DNSSEC this cannot be detected. Is that limitation acceptable as documented?

#### Settled

Decided by the maintainer or settled in the code.

**1.** **MSRV: decided by the maintainer on 2026-11-14 — 1.99** (section 13.1).

**2.** **Rate-limit answers to non-idempotent requests.** The earlier TXT-only implementation
retried any request after a 429, on the grounds that a rate-limited request was not executed.
`AGENTS.md` says only idempotent requests are retried automatically, and this design follows it:
such a request returns `RateLimited` and the caller repeats the operation. Allowing the retry is a
one-line change in the transport if the rule is meant to permit it. The same reading is applied to a
401 for a cached token: an idempotent request is repeated with a new token, a non-idempotent one is
not and returns a retryable error (section 5.3). The earlier implementation repeated both. Settled:
the maintainer accepted the rule as it stands (introduction); the transport marks requests
idempotent or not (`src/http/request.rs`).

**3.** **Honest outcomes.** Settled in the code: acme-dns removal returns `Unsupported` and every
acme-dns add `Accepted`; blind RFC 2136 writes return `Accepted`; `check` reports in
`credentials_verified` whether credentials were actually tested. Applications ported from the
earlier implementation handle these three changes. Settled: in the code (acme-dns, RFC 2136 and
`CheckReport::credentials_verified`, `src/provider.rs`).

**4.** **Default resolvers of the inspector.** Cloudflare, Google and Quad9 by default means the
zone names an application inspects are sent to those services unless it configures others. The
alternative is no default and a required list. Settled: the maintainer accepted the defaults
(introduction); the defaults are in `src/inspector/config.rs`.

**5.** **Iterative resolution from the root: not added on 2026-11-14, added on 2026-12-06.** One
earlier implementation has it, with detection of intercepted port 53 and a fallback mode. This
design replaced it by resolver-based discovery and static lists (section 8.1), and the maintainer
decided on 2026-11-14 not to add it, with the note that should "what the internet sees, independent
of any resolver" become a requirement, it would be an addition to `NsDiscovery`, not a redesign. The
requirement arrived on 2026-12-06 from an application that replaces its own zone-check resolver by
the inspector and needs the name servers of a zone found without an external resolver; the
maintainer passed it on for implementation. Added, as that addition: `NsDiscovery::Iterative` with
the root hints as its setting (`ROOT_SERVERS` compiled in, `NsDiscovery::from_root()`),
`NsSource::Iterative`, and the causes `RootUnreachable` and `NotDelegated` of a failed discovery
(section 8.12, decision 111). Discovery through resolvers is unchanged and remains the default. The
fallback of the earlier implementation is not in the crate: when the root cannot be reached the
error says so and the application chooses what to ask instead (section 8.12 gives the reasons). What
only use will show: how the descent fares in networks that intercept port 53, which the crate
reports as `RootUnreachable` and does not detect as such.

**9.** **Order of record-level work.** Settled in the code: every provider whose API allows it has
record-level operations (section 11.2). What remains is Beget, point 20.

**10.** **Trust anchors.** Settled (decided by the maintainer on 2026-11-16, section 5.1): the
application chooses the set with `ContextOptions::trust_roots`. The default is Mozilla's root
certificates compiled into the crate; the operating system's store is used only with the
`platform-verifier` feature and `TrustRoots::Platform`; the Russian Trusted Root CA is compiled in
and trusted only with `ContextOptions::russian_trusted_root`; the certificates of
`ContextOptions::extra_root_certificates` are trusted in addition.

**11.** **Strict settings.** Settled in the code: every `…Config` refuses unknown keys
(`deny_unknown_fields`), so an application strips its own keys before calling the crate.

**12.** **Timeweb Cloud: decided by the maintainer on 2026-11-14 — the v2 endpoints only.** Records
are written with v2. The API has no v2 listing, so reads use the v1 listing calls, which are not
marked deprecated (section 11.3); say if that is not acceptable. The v1 writes, which the provider's
API description marks as deprecated, are not used: lego's issue tracker (issue 3119, 2026-05-22)
shows the v1 create refusing `_acme-challenge` names with `bad_subdomain_name` while v2 accepted
them.

**14.** **Hard rule 2 against writers outside the process: accepted by the maintainer on
2026-11-14.** At Selectel v2, Beget and Cloud.ru the API offers neither a per-value call nor a
conditional write, so a TXT value operation cannot rule out overwriting a value that another
process, or a person in the control panel, adds between the client's read and its write; at Beget
the same holds for an A or MX record added at the name in that window. Inside one process the
per-name lock closes the gap; outside it nothing can. The capability `txt_values == ReadThenWrite`
states this. The accepted reading of hard rule 2 is: guaranteed within a process, best effort beyond
it where the API gives no means.

**15.** **Proxy: decided by the maintainer on 2026-11-14 — an explicit setting; implemented.**
`ContextOptions::proxy` takes an `HttpProxy` (URL, optional user name, password as `SecretString`,
exclusions). Supported: `http://` and `https://` proxies with `CONNECT` tunnels for HTTPS providers
and Basic proxy authentication; SOCKS5 (`socks5://`, `socks5h://`) with username/password
authentication; a list of hosts reached directly. Environment variables stay ignored (section 5.1).
Decided by the maintainer on 2026-11-15: refused proxy credentials are `Error::ProxyAuth`, a kind of
their own; an `http://` proxy on another host stays allowed, with the unencrypted proxy credentials
described in the documentation; SOCKS5 and the exclusion list are added. A refused certificate of an
`https://` proxy is `Error::Config`; a proxy that cannot be reached, stalls or refuses the tunnel
gives `Error::Transient` (section 5.3).

**16.** **Private name-server addresses are refused by default** in the inspector. Deployments whose
authoritative servers are internal must set `allow_private_addresses` or use `NsDiscovery::Static`.
The earlier implementation accepted them by default. Settled: the maintainer accepted the refusal by
default (introduction); `allow_private_addresses` is `false` by default in
`src/inspector/config.rs`.

**24.** **reg.ru `INVALID_DOMAIN_NAME_FORMAT`: decided by the maintainer on 2026-12-06 — kept** as
"zone not found". The documentation does not say when the code is returned. Observed against the
live API on 2026-12-06 (a probe of plain calls and `live_regru_probes`): `zone/get_resource_records`
answered it, with the text `<name> is invalid or unsupported zone`, for a name with a space, for a
name with an empty label and for a well-formed name under a top-level domain the registrar does not
serve (`.invalid`), and `zone/nop` answered it for the last as well; a valid name the account does
not hold (under `.ru`) was answered `DOMAIN_NOT_FOUND`,
`Domain <name> not found or not owned by You`. The crate validates names before any request, so a
malformed name does not reach the API, and a zone under an unsupported top-level domain is a zone
the account does not have (`classify` in `src/providers/regru/api.rs`).
