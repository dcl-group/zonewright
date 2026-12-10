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
status column says which are open, and for an open item the provider column names only the providers
for which it is still open (the item's text has what was settled for the others).

| Item | Subject                                          | Status         | Provider                                  |
| ---- | ------------------------------------------------ | -------------- | ----------------------------------------- |
| 1    | MSRV 1.99                                        | Settled        | -                                         |
| 2    | Rate-limit answers to non-idempotent requests    | Settled        | -                                         |
| 3    | Honest outcomes                                  | Settled        | -                                         |
| 4    | Default resolvers of the inspector               | Settled        | -                                         |
| 5    | Iterative resolution from the root               | Settled        | -                                         |
| 6    | TXT character-string boundaries                  | Settled        | -                                         |
| 7    | SOA and apex NS not writable                     | Settled        | -                                         |
| 8    | Beget POST for credentials                       | Open: live run | Beget                                     |
| 9    | Order of record-level work                       | Settled        | -                                         |
| 10   | Trust anchors                                    | Settled        | -                                         |
| 11   | Strict settings                                  | Settled        | -                                         |
| 12   | Timeweb Cloud v2 endpoints                       | Settled        | Timeweb Cloud                             |
| 13   | Typed views for more types                       | Settled        | -                                         |
| 14   | Hard rule 2 outside the process                  | Settled        | Selectel v2, Beget, Cloud.ru              |
| 15   | Proxy                                            | Settled        | -                                         |
| 16   | Private name-server addresses                    | Settled        | -                                         |
| 17   | Value forms that only a live run shows           | Open: live run | Cloud.ru, Hetzner, Route 53, VK Cloud     |
| 18   | Timeweb Cloud subdomains                         | Settled        | Timeweb Cloud                             |
| 19   | VK Cloud in-place updates                        | Open: live run | VK Cloud                                  |
| 20   | Beget record level                               | Open: live run | Beget                                     |
| 21   | Types listed but not written                     | Open: live run | Hetzner                                   |
| 22   | nic.ru staging                                   | Settled        | nic.ru                                    |
| 23   | RFC 2136 servers                                 | Settled        | RFC 2136                                  |
| 24   | reg.ru INVALID_DOMAIN_NAME_FORMAT                | Settled        | reg.ru                                    |
| 25   | Default TTL where only the schema speaks         | Open: live run | Hetzner                                   |
| 26   | Yandex Cloud TXT without quotes                  | Settled        | Yandex Cloud                              |
| 27   | Yandex 360 name form                             | Settled        | Yandex 360                                |
| 28   | Timeweb Cloud names in a subdomain listing       | Settled        | Timeweb Cloud                             |
| 29   | Beget answer for a name without records          | Open: live run | Beget                                     |
| 30   | reg.ru TXT text alphabet                         | Settled        | reg.ru                                    |
| 31   | Live check of the Gcore client                   | Settled        | Gcore                                     |
| 32   | Live check of the EdgeCenter client              | Open: live run | EdgeCenter                                |
| 33   | Live check of the deSEC client                   | Open: live run | deSEC                                     |
| 34   | Live check of the DNSimple client                | Open: live run | DNSimple                                  |
| 35   | Live check of the Gandi client                   | Open: live run | Gandi                                     |
| 36   | Live check of the Porkbun client                 | Settled        | Porkbun                                   |
| 37   | Live check of the OVHcloud client                | Open: live run | OVHcloud                                  |
| 38   | Live check of the Google Cloud DNS client        | Open: live run | Google Cloud DNS                          |
| 39   | Live check of the Azure DNS client               | Open: live run | Azure DNS                                 |
| 40   | Waiting for an asynchronous removal              | Open: live run | Cloud.ru, Google Cloud, Hetzner, Route 53 |
| 41   | Clock allowance in a signed JWT                  | Open: live run | Google Cloud                              |
| 42   | Cloud.ru listing filter                          | Open: live run | Cloud.ru                                  |
| 43   | reg.ru removal matching                          | Settled        | reg.ru                                    |
| 44   | Selectel v2 long TXT strings and duplicates      | Settled        | Selectel v2                               |
| 45   | Kept TXT forms not yet observed                  | Open: live run | the five kept, six unverified             |
| 46   | RFC 2136 extras against local servers            | Settled        | RFC 2136                                  |
| 47   | Apex probes in a throwaway zone                  | Settled        | Cloudflare, Gcore, Yandex Cloud, DO       |
| 48   | First apex runs of the documented writes         | Open: live run | Azure DNS, Route 53, Google Cloud         |
| 49   | DNSimple apex NS records after a write           | Open: live run | DNSimple                                  |
| 50   | Gandi default name servers                       | Open: live run | Gandi                                     |
| 51   | EdgeCenter MNAME on a plan without the right     | Open: live run | EdgeCenter                                |
| 52   | OVHcloud SOA endpoint                            | Open: live run | OVHcloud                                  |
| 53   | VK Cloud RNAME update                            | Open: live run | VK Cloud                                  |
| 54   | reg.ru SOA times                                 | Settled        | reg.ru                                    |
| 55   | DS writes at Cloudflare and Porkbun              | Settled        | Cloudflare, Porkbun                       |
| 56   | New paths of the verified clients, live          | Open: live run | the five kept, Gcore, DO, reg.ru, Hetzner |
| 57   | Google Cloud DNS serial                          | Open: live run | Google Cloud                              |
| 58   | Yandex Cloud and Selectel v2: not covered        | Open: live run | Yandex Cloud, Selectel v2                 |
| 59   | Gcore and DigitalOcean: not covered              | Open: live run | Gcore, DigitalOcean                       |
| 60   | Cloudflare, Porkbun, nic.ru, reg.ru: not covered | Open: live run | Cloudflare, Porkbun, nic.ru, reg.ru       |
| 61   | Live check of the GoDaddy client                 | Open: live run | GoDaddy                                   |

#### Open: needs a live run

Only a run against the provider's real API can answer these. Running it is the maintainer's
initiative (`AGENTS.md`).

**61.** **Live check of GoDaddy.** Authenticated live read and listing requests worked. An
SOA-filtered listing returned an empty-data placeholder with only TTL, initially causing a parse
failure; `get_soa` exposes the TTL and record listing skips the placeholder. TXT forms, TTL bounds
and selected record forms were probed; the observations and their limits are in
[the evidence record](../verification/0.5.1.md). Check pagination and stable IDs, the remaining
writable record types and value forms, connection checks, and whether writes are served by every
authoritative name server, following `TESTING_PROVIDERS.md`. In particular, verify SOA handling and
the handling of an uncertain create without replaying it blindly. Only the maintainer decides when
to run the tests and whether the client can be marked verified.

**8.** **Beget.** The client sends credentials in a POST body so they stay out of URLs and proxy
logs. Whether the API accepts POST for these functions is not confirmed by any source; the reference
client uses GET with credentials in the query string. It needs a live check before the client is
relied on. If POST is not accepted, the choice is between sending the password in a URL and not
supporting the provider; this design would not do the former without the maintainer's decision.

**17.** **Value forms that only a live run shows.** Where the provider's sources are silent, the
clients assume a form and refuse what they cannot send safely: names in listings (trailing dot,
relative names, `@` for the apex) at DigitalOcean, Timeweb Cloud, VK Cloud, Yandex 360 and Yandex
Cloud; names inside values without the trailing dot, read as non-canonical data at Selectel v2 and
Yandex Cloud (section 11.3); the spelling of TXT content in listings at Cloud.ru, Selectel v2
(unquoted content is non-canonical at both levels) and Yandex Cloud (how unquoted text with spaces
is stored, and whether a value the client writes in double quotes comes back as written); how
escapes inside TXT values are stored at Hetzner, Route 53 and Selectel v2 (at Cloudflare it was
settled on 2026-12-06 to 2026-12-08, below). Items 26 to 28 are the cases where the assumed form can
make a client refuse or misread a whole listing. The `live_<id>_record_round_trip` tests exercise
the common forms. Which providers should be run first?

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
writes TXT `data` as the value at both levels and refuses a backslash (the TXT value operations
before any request, `set_rrset` after its read and before any write); until then it wrote plain
values only and read `data` beginning with a quote as zone-file text. A probe of 2026-12-07 settled
the rest: a space at either end and two spaces in a row are stated back and served as sent, and the
client writes them; an empty `data` is refused (`422`, "Data can't be blank"); a tab is stated back
as sent and served without it, so the client keeps refusing control characters. A probe of
2026-12-08 settled `@` as the stated form of a target equal to the domain.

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
itself, and carries unquoted content with a backslash as non-canonical data. Probes of 2026-12-07
and 2026-12-08 settled the rest: an empty value is refused by the API (code 9007); a control octet,
a tab, octets that are not UTF-8 and UTF-8 text of 300 octets, in quotes, were stored and served as
sent; unquoted content is served with its backslash escapes read (`a\065` as `aA`, a backslash at
the end dropped), and quoted content that is not a sequence of quoted strings as one string of its
text; a zero octet was stored and served as sent. The client now writes every value but an empty
one, and reads every form as the name servers serve it.

Selectel v2, live run of 2026-12-06 (a probe of plain requests, the listing afterwards, and the
zone's name servers): settled for this provider. TXT content must be quoted: `hello`, `two words`
and unquoted UTF-8 text are refused with `422`. Quoted content is listed back byte for byte and
served as the octets it denotes: `"a" "b"` as two strings, `"in\"ner"`, `"back\\slash"`,
`"caf\195\169"`, raw UTF-8 inside the quotes (listed as raw UTF-8), `"v=DKIM1; k=rsa; p=abc"`. So
the API's handling of escapes is established, and the client writes every TXT value as its canonical
text at both levels; a value with `"`, `\` or a byte outside printable ASCII was refused until then.
A name without the trailing dot inside a value is refused with `422` ("Not in expected format
(parsed as '<the same with the dot>')": CNAME `target.example.net` and `www`, MX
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
the ends. A value with two spaces in a row was accepted and listed as sent in a later probe; the
probe of 2026-12-07 saw every name server serve each run of spaces as one space (`"two spaces"`), so
the client goes on refusing it. Values of 255, 256, 512, 1024 and 2048 octets were stored and served
as sent, in strings of 255; one of 4096 octets was refused (`400` `validation_error`), as were a
tab, 0x01 and 0x7f. The client therefore writes, at both levels, a value of printable ASCII without
`"` and `\`, with no space at either end and no two spaces in a row, of any length, and refuses
every other (the TXT value operations before any request, `set_rrset` after its read and before any
write); `txt_plain_only` is false and the client's own check does the refusing. The probe of
2026-12-07 found values of 2100, 3000, 4000 and 4095 octets refused as well, so the API's limit lies
between 2049 and 2099 octets; the client sends any length, and the refusal is the API's, with
nothing written.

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
with an opaque `nextPageToken`, `pageSize` over 1000 and a token the API did not issue are `400`; a
later probe of the same day followed the token through pages of two and read the seven record sets
of the zone, each once, the last page without a token.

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

Yandex Cloud, the second standard probes of 2026-12-07 (plain requests, the listings, both name
servers; the client's reading by `live_yandex_cloud_foreign_forms`). Names inside values: NS, PTR,
SVCB and ANAME targets without the trailing dot are served absolute, so the client now reads them as
the canonical absolute name, as it read CNAME, MX, SRV and HTTPS; `@` is refused as CNAME, ANAME, NS
and PTR data and as an MX exchange, and accepted as an SRV and SVCB target, served as the root,
which the client now reads. Values: a CAA tag the record types page does not list is stored and
served as sent, so the client writes any tag; a CAA value with an escaped backslash is served
without it, so the client still does not send one; `ech`, `echconfig` (served as `ech`) and a
numbered key are stored and served in SVCB and HTTPS, so the client writes `ech` and numbered keys
in the unquoted form seen and reads `echconfig` as `ech`; a name with an escape is refused. TXT:
`"a"b` and `a"b"` are served as two strings and read so; an unterminated quote is refused, and so is
a quoted string over 255 octets with escapes (the client writes 255-octet chunks). A JWT refused for
its signature, `kid`, `iss`, `aud` or a past `exp` is `401` with code 16, each with its own message.
One `updateRecordSets` takes at most 1000 additions (the client sends one); an addition over the
account's quota of 1000 record sets is `429`, code 8, with a `QuotaFailure` detail and no
`Retry-After`, and writes nothing: the client reports it as `Error::Rejected`, not as a rate limit.
The listing returned the zone's 503 record sets in one page of `pageSize=1000`, ordered by name and
type; a listing over one page cannot be made on this account, whose quota of record sets is 1000. On
2026-12-08 a second public zone of a name the folder holds was refused (`400`, code 9, "is
occupied") and a private one accepted beside it, and 20000 reads in 396 seconds met no rate refusal.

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
levels, decodes the listed form, and refuses (the TXT value operations before any request,
`set_rrset` after its read and before any write) what the API changes or cannot state back: white
space at either end, a quote at the end, an empty value, more than 255 octets, a control character,
octets that are not UTF-8; `txt_plain_only` is false. Until then only plain values were written. Not
observed: where between 239 and 300 characters the length limit lies and what it counts; an empty
text; a control character; white space other than a space at the ends; two quotes at the end of a
text; a text that ends with a backslash, which the client sends on the strength of the backslash
inside one. `live_yandex_360_assumptions` passed on the live API on the same day with the client as
changed: TXT values with a quote, a backslash, text outside ASCII and a semicolon, through
`set_rrset` and through the value operations, each served by both name servers as written. A review
then found that a TTL change of a TXT record that stays sent the listed, escaped text back in the
edit, which would store its backslashes as part of the value; the edit now sends the decoded value,
as a create does, and a record whose listed text cannot be decoded is not edited (`InvalidInput`
after the read and before any write). The run of the extended live test on 2026-12-06 showed the
live edit taking `text` as a create does: the set read back with its values unchanged and TTL 600,
and the name servers served it so. Settled on 2026-12-07 (the `tails-txt` probe of plain requests):
the limit is 255 octets (255 taken, 256 to 299 ASCII letters and 128 two-octet characters refused);
an empty text and one of spaces only are "text missing"; a tab at either end is removed as a space
is; a tab, a newline and U+0001 inside are stored, listed as `\009`, `\010`, `\001` and served; two
quotes at the end lose only the last in the listing; a backslash at the end and a quote at the start
are stored, listed escaped and served as sent. The client now writes the control characters U+0001
to U+001F inside a value and refuses U+0000, U+007F and U+0080 to U+009F, which were not tried.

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
serve it without the backslash; a probe of 2026-12-07 showed that the name servers read the stored
text as a zone file does (`\\` served as `\`, `\q` as `q`), so the client reads listed content the
same way and sends a `\` doubled (item 30). A third probe, on 2026-12-07: a text with a quote at one
end only (`"open quote`, `close quote"`) is listed and served as written, so the client writes it
and reads listed content with a quote at its start and none at its end as the text itself. Not
observed: listed content with a quote at both ends, which the API strips on the way in; the client
reads such content as presentation format and never writes it.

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

Settled. The two cases left by the maintainer's earlier decision not to write at the zone's own name
were probed on 2026-12-08, with the maintainer's permission, by plain requests that deleted what
they made: an MX record at the zone itself is in the zone's `v1` and `v2` listings without
`data.subdomain` and with the zone in `fqdn`, where the client reads it; an SRV record of the owner
`_svc._tcp.<zone>`, created through the zone's path, is in the zone's listing in that form and in
the listing of `_svc._tcp.<zone>` with the same identifier, as the client assumed, was served by all
four name servers, and was deleted through the zone's path. The same day the zone's listing held the
provider's SPF text at the zone itself as a record of its own, and a TXT record created there was
served beside it. A CNAME at a new subdomain beside the provider's TXT record was served alone, for
a TXT query too, and the zone went on being published.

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
the weight as 0 (section 11.3). The live series of 2026-12-07 (`live_timeweb_cloud_assumptions`)
updated SRV records through the client: a change of the port alone, a change of the target and a
change of the TTL alone, each read back and served as written. The probe of 2026-12-07 (plain
requests) found `_SIP` and the protocol `_xyz` refused (`400` `validation_error`), a service of more
than 24 characters refused (`400` `bad_request`), and the service `sip`, without its underscore,
accepted (`201`). That record stopped the publication of the whole zone: the four name servers took
no change for about 16 hours, until it was deleted on 2026-12-08 through the path of its owner name
`sip._tcp.<name>` (the path of the name it was created through answered `404`), and the serials
moved within 25 minutes. The client refuses such an rrset before any request, as it refused any name
without two underscore labels, and deletes one another writer made through its owner name (section
11.3).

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
them ("flag invalid"). The client now refuses other tags and values with a space after the read and
before any write, and changes the TTL of a CAA set by edits. Settled on 2026-12-07 as well (the
`tails-values` probe): the flags 2 to 255 were taken and served, 256 refused ("flag invalid"); a
quote and a backslash inside a CAA value were stored, listed escaped and served, and the client
writes them; a value outside ASCII was stored as its A-label, and the client refuses it; the root as
an MX exchange, an SRV target and a CNAME target was taken and served, and the client writes it; an
SRV and an NS target without the dot got one appended; both name servers answer a question at or
below a delegated name with a referral without the AA flag, the NS set in the authority section. An
NS record at the domain itself and an NS target that is the root stay untried; the client writes
neither.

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
removal on a rule seen once, and the served form is unknown. Probes of 2026-12-07 and 2026-12-08: a
target other than `.` is refused (`HTTPS_TARGET_INVALID`); two records with the target `.` and other
values were stored and served as `<prio> . <params>`; both were removed with the same form,
`<target> <value>` without the quotes and `priority` equal to `prio`, after the listed content and
name and type alone had been answered `RR_NOT_FOUND`. HTTPS stays read only: a replacement was not
tried, only the target `.` is taken (an application cannot write the alias form or a host target),
and the removal form, now seen three times, rests on rebuilding the content from the listing. NS
record numbers 0 and repeated were accepted, and CAA tags other than `issue`, `issuewild` and
`iodef` and flags other than 0 and 128 are refused (`TAG_INVALID`, `FLAGS_INVALID`; the client
refuses them first).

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
  next operation): none was seen, and refusals with codes 4019, 4023 and 4025 all came with `409`;
- which SRV services the API takes: its own list, not published (`_sip` taken; `_svc`, `_1` and
  unregistered names refused with code 4315).

Observed on 2026-12-07 (probes of plain requests) and settled: an SRV target inside the zone is
listed relative and the zone itself as `@`; SRV names are taken as `_service._protocol` followed by
any labels or `name._service._protocol`; commits are refused with `409` for a CNAME next to other
data (code 4023) and two CNAMEs at one name (4025), besides 4019; every refusal seen had a 4xx
status.

Observed on 2026-12-07 and settled: an AAAA record at the name satisfies the check behind code 4019,
a wildcard covering the name and a CNAME at it do not, the check applies to DNAME targets too, and
MX and SRV targets inside the zone are not checked; PTR and DNAME targets inside the zone are listed
relative, and the zone itself as a target is listed as `@`, which the client reads as the zone.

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
quotes, was stored, listed and served as `quoted`: the quotes around a text are stripped. A third
probe, on 2026-12-07: a text with a quote at one end only was listed and served as written; spaces
at either end were dropped and two spaces in a row kept; a tab was dropped and the control character
0x01 kept; an empty text was refused (`NO_PARAM`); 1024 characters were accepted and 2048 refused
(`TEXT_TOOLONG`). A fourth probe of 2026-12-07: 0x02, 0x1F, 0x7F and a carriage return stored and
served as sent, a line feed dropped; `café`, a CJK text and an emoji refused
(`TEXT_CONTAINS_INVALID_CHARACTERS`); 1100 characters refused; `back\qslash` served as `backqslash`
and `two\\back` as `two\back`.

The client's capabilities no longer say `txt_plain_only`: it sends printable ASCII, spaces, `\`
(doubled) and `"` inside the text or at one end included, and the control characters seen stored and
served (0x01, 0x02, 0x0D, 0x1F, 0x7F), of any length (the API's refusal of a longer text is
`InvalidInput`; where between 1025 and 1099 characters `TEXT_TOOLONG` begins was not tried). It
refuses (the TXT value operations before any request, `set_rrset` after its read and before any
write) a value with a `"` at both ends, a space at either end, a tab or a line feed (the API stores
another text), an empty value (the API refuses it), text outside ASCII (refused) and other control
characters (not tried) (`src/providers/regru/txt.rs`). Listed content with a backslash before
anything but a backslash or a letter is not read as a value.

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

Probes of the evening of 2026-12-07 (plain requests of the local probe script, and the ignored test
`live_gcore_foreign_sets` on the sets they made) settled what the series had left. Rrsets the client
does not write: the Free plan takes pickers (the answer then also states them as `filters` and with
a non-zero `filter_set_id`), rrset `meta`, a disabled record and a record `meta`; a `filter_set_id`
sent in a create is ignored. The client refuses every operation on the first two without a write,
reads the others, and left every field it does not model unchanged at the API (a disabled record, a
record `meta`) through an add, a replacement and a removal; adding the value of a disabled record
enables it. The TXT forms: the empty string, `\000` and other control octets, a raw tab, a quote at
one end, `\` at the end (dropped), `\` before a character outside ASCII (that character), `\` before
one or two digits (the digits), 1000 octets were taken and served as listed in
`src/providers/gcore_shared/content.rs`; 4096 octets were refused (at most 4000 characters). CAA
values are read by the TXT rules; quotes, spaces and text outside ASCII are taken; a name with an
escaped octet is refused. PTR, HTTPS, SVCB and DS are taken in the forms the client now writes. A
`PUT` of a missing rrset creates it; a read of a name with a trailing dot, in upper case or outside
the zone is `404`; `id` members of a write are ignored; an invalid key is `401` ("invalid or expired
permanent token"); an NS rrset below the zone is answered with a referral (authority section, `aa`
set); 300 reads in a burst and 100 at one a second met no refusal. The client and the mock follow
these observations. By the maintainer's decision of 2026-12-08, plans other than Free (whose minimum
TTL Gcore's documentation states: 30 s on Pro, 1 s on Enterprise) and a revoked token are tested
against the mock only; disabled and secondary zones are asked by the probe `zones`, which creates
and deletes a throwaway zone, and the rate of writes by the probe `wrate`, until their runs are
recorded here.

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
quoted strings with escapes; CAA and TLSA, first taken from dns-update's code, were written, read
back and served as written by the live runs of 2026-12-06 and 2026-12-07); a TTL of 600 is accepted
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
were served 5 seconds after the create. Both were run again on the fixed code in the final series of
the five live tests, which passed on 2026-12-07 (commit dfba9be63aa2; `PROVIDERS.md`). A probe of
the same day sent three series of 60 pings one after another, about one a second, and all were
accepted; the client now spaces its requests by `min_request_interval_ms`, 1000 ms by default.
Probes of plain requests later that day closed the rest (`records.rs`, `api.rs` and `config.rs`
record each): 240 zone reads at about one a second held, and a refusal was over within 15 minutes;
the TTL 60 the account stores is now the client's minimum (the documentation's "typically 600" is
the mock's case of another account); SSHFP, HTTPS and SVCB in the forms tried, a null MX, an SRV "no
service" and CAA with any tag and with `;`, spaces, backslashes and UTF-8 are written; TXT control
octets (the octet 0 included, 2026-12-08) and octets that are not UTF-8 are written as `\DDD`; the
series of 2026-12-08 found a set written with the TTL 60 served with 60; every TXT form another
writer may store is read as served; a change of only an MX or SRV priority is an edit in place; an
MX or NS target that reads as an IPv4 address, which the API refused, is refused before any write; a
wrong secret (`INVALID_API_KEYS_002`) is `Auth`; NS delegations below the zone are referred to with
exactly the written set. Mock-only, because the account cannot show them: more than 1000 domains, a
domain not delegated to the provider, a revoked key, an account minimum TTL above 60.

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
nothing but white space and double quotes is refused before the removal is sent, since the API
strips quotes around a TXT text when it stores one (item 30) and might take such a content as none,
which removes every record of the type at the name; that was not tried.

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

**45.** **Kept TXT forms not yet observed** (item 6; section 4.4). A kept write sends only the
string forms seen stored, listed and served; every other form is `InvalidInput` after the read and
before any write, and a kept read takes an unseen listed shape as non-canonical data (section 11.3).
The forms to write, each read back through the API and asked at every authoritative server with
`served_txt` printed, on the test zones under generated names, never at the apex: Selectel v2 and
Yandex Cloud, settled by the probes of 2026-12-09 (below); Cloudflare `"a" "" "b"`, `"a""b"`,
`"<254>" "<46>"` of UTF-8, and unquoted content over 255 (which cuts the servers serve); Porkbun
`"a" "" "b"`, `"a""b"`, three strings of exactly 255; nic.ru strings 255 + 255 + `x`, one string of
510, 254 + `x`, a string of 255 last. At the providers not yet verified (Azure DNS, Google Cloud
DNS, Route 53, deSEC, Hetzner, Gandi) the first live run writes `"ab" "cd"`, `"<100>" "<200>"` and
one quoted string over 255, which says whether the provider keeps strings at all; they are `NotKept`
until then. Each form observed is added to the client's kept checks (`can_send` and the kept reader
in the provider's `records.rs` or `txt.rs`) and its mock; a form not observed stays refused. None
blocks the release. Also not observed, at Cloudflare and Porkbun: whether the API takes two records
at one name whose joined value is equal in different strings (`"ab"` and `"a" "b"`; Cloudflare
refuses an identical record with code 81058), so a kept set holding such a pair is `InvalidInput`
before any write until a probe shows the pair taken (the review of 0.5.0, S1); and whether an empty
string first or last (`"" "x"`, `"x" ""`) is taken and how it is listed and served (Cloudflare reads
it as non-canonical).

Selectel v2, probe of 2026-12-09 (plain requests, each form at a name of its own, read by its
identifier, listed and asked at the zone's four name servers): `"a" "" "b"`, `"" "x"`, one string of
255 alone, `"<255>" "<255>" "x"` and `"a " "b"` were taken, listed byte for byte and served string
for string. The client writes them since; still not observed and refused, and read as non-canonical
data: every other form with an empty string beside others, `"x" ""`, two in a row and more strings
around one included (decision 149 (7), narrowed after the second review of 0.5.0). Yandex Cloud,
probe of the same day (plain requests, `getRecordSet`, the listing, both name servers): `"a" "" "b"`
and one quoted string of exactly 255 were taken, listed as sent and served as written; one quoted
string of 256 was stored cut, 255 and 1, and served so; `"ab"` with `"a" "b"` in one `data` list was
taken, listed in that order and served as two records (the duplicate rule compares strings, not
joined values). The client writes the first and the pair since (its refusal of the pair is gone); a
kept string over 255 is never written. Still not observed and refused there: every other form with
an empty string beside others (decision 149 (7)).

Cloudflare, probe of 2026-12-09 (plain requests, read by identifier, listed, both name servers):
`"a" "" "b"` was taken, listed and served as three strings; `"a""b"` was stored and listed as
`"a" "b"` and served as two strings; UTF-8 in two strings of 254 and 46 octets was listed with
`\DDD` escapes, cuts kept, and served so; unquoted content of 300 octets was listed as one word and
served as 255 and 45. The client writes `"a" "" "b"` since (no other form with an empty string,
decision 149 (7)), and reads listed unquoted content over 255 in cuts of 255. Porkbun, probe of the
same day: `"a" "" "b"` and three strings of 255 were taken, listed as sent and served string by
string; `"a""b"` was listed verbatim and served as two strings. The client writes the first two
since and reads all three so. nic.ru, probe of the same day (four records committed, listed and
asked at the five name servers): every record was listed as sent, and 255 + 255 + `x`, 254 + `x` and
`x` + 255 were served cut otherwise (255, `""`, 252, `aaa`, `x`; 254, `" "`, `x`; `x`, 251, 4), one
string of 510 as 255 + 255. With the earlier observations, every served form is the strings joined
by `" "` and cut into quoted pieces of 255 octets (section 11.3). The client writes and reads as
listed only the forms seen served so (decision 149 (8), narrowed after the second review of 0.5.0):
one string of at most 254 octets of text and two strings of at most 19, and reads one listed string
over 255 octets of ASCII in cuts of 255. What these probes left open is item 60.

**46.** **RFC 2136 extras against local servers: settled in the code on 2026-12-09** (decision 147).
Kept TXT, `get_soa`, `update_soa`, the apex NS replacement and DS at a delegation were offered from
the RFCs; on 2026-12-09 the ignored tests of `tests/rfc2136_servers.rs` ran them against BIND
9.20.30, Knot DNS 3.4.6 and PowerDNS 4.9.20 (Debian 13 packages, loopback, the synthetic zone
`zw.test`, no delegation), with the extensions the review of 0.5.0 asked for (its M5):

- `kept_txt` and `kept_txt_forms`: every form the client offers (the list of the mock test
  `rfc2136_kept_txt_refuses_unseen_forms`: `""`, `"" "" ""`, `"a" "" "b"`, one and two 255-octet
  strings, 40 strings, binary octets, quotes and backslashes, and RDATA of 250 strings of 255
  octets), each written as given, read back by a query and by the zone transfer, `Unchanged` when
  repeated, and removed by `remove_txt_value` of its joined value; a change of the cuts alone is a
  replacement. All three keep every form. The record of 64000 octets is stored and served by all
  three; its conditional repeat cannot fit one message (refused before any request), and PowerDNS
  cannot transfer the zone while it holds it ("attempt to write an oversized chunk"; `list_rrsets`
  fails with `Transient`). `joined_writes_keep_cuts`: a TTL-only joined `set_rrset`, `add_txt_value`
  and `remove_txt_value` keep another writer's strings (the defect class of the review's M1; the
  client writes a record that stays with its RDATA as read).
- `soa_and_apex_ns`: every SOA field, each with the serial as read plus one, which the server keeps.
  A record change advances the serial: by one at BIND and Knot DNS, to the date form `YYYYMMDDnn` at
  PowerDNS (its default `SOA-EDIT-DNSUPDATE`), so `soa_serial` stays `Unknown`, with these facts in
  the rustdoc of `rfc2136/meta.rs` and `soa.rs`. PowerDNS answers NXRRSET to a value prerequisite on
  the SOA it serves once an UPDATE replaced that SOA, until another change advances the serial (its
  database holds the replaced SOA with trailing dots that its own prerequisite check does not
  match). The client reads the SOA again after such an NXRRSET and, when it is unchanged, answers
  `Error::Conflict` with nothing written (`rfc2136/soa.rs`; decision 149 (2): the update is never
  sent without its prerequisite). At PowerDNS the first field is taken and the next ones are
  `Conflict`; each of them is taken after a change of another record. The mock reproduces PowerDNS
  by default (`Control::lenient_soa_prerequisite`). PowerDNS replaces the SOA's data and keeps its
  TTL, which BIND and Knot DNS take from the added RR; no UPDATE changes it there (the deletion of
  the SOA rrset is ignored), so `SoaField::Ttl` is withheld from `soa_fields`.
- `apex_ns_replacements`: a disjoint replacement and back, and an NS RR another writer adds after
  the read (`PreconditionFailed`, nothing written), on all three. Knot DNS answers NOERROR to an NS
  RR the apex holds added again with another TTL and keeps the TTL (BIND and PowerDNS take it), so a
  TTL-only change was reported `Replaced` with nothing changed; the client now refuses a new TTL for
  the apex NS rrset while one of its records stays (`InvalidInput`, after the read and before any
  request).
- `ds_at_a_delegation`: written, answered with AA from the parent side, transferred, deleted.
- `server_observations`, sent by `nsupdate`: an SOA with a lower or equal serial is ignored
  (NOERROR), a greater one is taken; a stale SOA prerequisite fails NXRRSET with nothing applied; a
  class-ANY delete at the apex, a delete of the last apex NS RR, of the apex NS or SOA rrset and of
  the SOA RR leave SOA and NS (NOERROR); a DS at the apex is ignored by BIND and stored by Knot DNS
  and PowerDNS (the client refuses it before any request).

PowerDNS runs there with `security-poll-suffix=` empty: by default it queries the system's resolver
for its security status when it starts. `pdns_soa_edit` (after the second review of 0.5.0, M1):
PowerDNS with `SOA-EDIT` `INCEPTION-INCREMENT` serves another serial than it stores while the stored
one is below the date form, and fails the prerequisite on the served SOA (`Conflict`, nothing
written); an update without the prerequisite overwrites an SOA another writer stored in between,
which is why the client sends none. Not run: BIND with inline signing (inferred to fail the
prerequisite the same way). Decision 147 (3) offered the kept reading ahead of the runs; the runs
now hold every form it offers, so decision 139's condition is met for RFC 2136 as for the other kept
clients (decision 149).

**47.** **Apex probes in a throwaway zone** at Cloudflare, Gcore, Yandex Cloud and DigitalOcean
(item 7; section 12.5). Each client's SOA and apex NS code (Gcore's in `gcore_shared/soa.rs`) or
plan waits for one run of `live_<id>_apex` in a zone created for it and not delegated, which
records: which SOA fields the API takes and reads back (Cloudflare `dns_settings` with its
documented bounds and plan-dependent fields; Gcore the form of `contact` and whether
`primary_server` and the serial are taken; Yandex Cloud the SOA record set through
`updateRecordSets`; DigitalOcean which TTL "can only have ttl changed" means), whether an NS target
can be added to the apex set and removed again, and whether the assigned servers answer an
undelegated zone (if not, serving is NOT COVERED and the API's read-back is the evidence, item 7). A
capability is offered for exactly the fields and actions the run saw taken and read back; until then
`get_soa`, `update_soa` and the apex NS write are `Unsupported` there.

Yandex Cloud, probe of 2026-12-09: settled for this provider. A throwaway zone was created (`200`,
the operation done at once, no price in any answer), probed and deleted (a read of its identifier
afterwards `404`, code 5, "Zone not found"); its assigned name servers answered it although it was
never delegated, so serving is covered. It held an SOA set of TTL 3600 and an NS set of the
provider's two servers. Each SOA field, MNAME included, and the SOA TTL, changed by an
`updateRecordSets` that deletes the set as read and adds the changed one, was taken, read back and
served at once; a smaller serial was taken too; an A set written below the apex left the serial as
it was; a second SOA added alone was refused (`400`, code 9, "already exist"). The apex NS set
widened by a target, reduced to that target alone, and put back was taken, read back and served each
time. So the client offers `get_soa`, `update_soa` of all eight fields, `soa_serial` `Application`
and `apex_ns` `Writable` (section 11.3). `live_yandex_cloud_apex` has not run; what the probe did
not cover is item 58.

Gcore, probe of 2026-12-09: settled for this provider. A throwaway zone on the Free plan was created
(`200`, two warnings naming the plan's limits, no price), probed and deleted (`GET` afterwards
`404`, "zone is not found"); its assigned servers answered it, so serving is covered. REFRESH,
RETRY, EXPIRE and `nx_ttl` were taken, read back and served; `nx_ttl` is served as MINIMUM and as
the SOA's TTL and is taken from 1 to 3600; REFRESH 0 silently became the default; `contact` and
`primary_server` were refused by the plan; a named serial was replaced by the Unix time, which every
write sets; a `PUT` that left members out reset them; the apex NS set was replaced whole, also by a
set without the provider's servers, and served. So the client offers `get_soa`, `update_soa` of
REFRESH, RETRY, EXPIRE, and MINIMUM with the TTL together (one value; one alone is refused before
any request), refuses REFRESH 0 before any request, resends every member, and has `soa_serial`
`Provider` and `apex_ns` `Writable` (section 11.3). This also answers, for Gcore, the question of
design section 3.4 whether a `PUT` resets an omitted member (it does), and of item 51 whether an
unchanged `primary_server` resent on a plan without the right is taken (it is).

DigitalOcean, probe of 2026-12-09: settled for this provider. A throwaway domain was created (`201`,
no plan or price), probed and deleted (`GET` afterwards `404`); its three servers answered it, with
serial 0 in the SOA and converging on a change within a minute or two. The SOA record's `ttl` is its
one writable member and sets the SOA's TTL, MINIMUM and the zone file's `$TTL` at once (at least
300; a change of `data` is answered `200` and ignored); NS records at the apex were added and
deleted one at a time, the provider's own included, and served. So the client offers `get_soa` (no
serial: the servers serve 0), `update_soa` of MINIMUM and the TTL together, `soa_serial` `Provider`
(the zone file's serial) and `apex_ns` `Writable` (section 11.3).

At both, one member of the API sets MINIMUM and the TTL of the SOA rrset at once: the clients offer
the two only together, with one value, and refuse an update naming one alone with
`Error::InvalidInput` before any request; `Capabilities` lists both fields, and its rustdoc and that
of `update_soa` say that such a pair exists (the lead's choice, decision 149 (1), with the
alternatives rejected there). `live_gcore_apex` and `live_digitalocean_apex` have not run; what the
probes did not cover is item 59.

Cloudflare, probe of 2026-12-09: settled for this provider. A throwaway zone on the Free plan was
created (`200`, price 0), probed and deleted (a read of its identifier afterwards `400`, code 1001);
its assigned name servers answered it, so serving is covered. `GET /zones/{id}/dns_settings`
reported `soa` with `mname` null, RNAME, REFRESH, RETRY, EXPIRE, `min_ttl` and a `ttl` of 3600,
while the SOA was served with TTL 1800 (`min_ttl`) and a serial the settings do not report. `PATCH`
of every SOA field within the bounds of the API page was refused with code 1003 ("Custom SOA records
are not available to this account or zone"), after the bounds themselves (code 1007), and nothing
changed; `ns_ttl` was refused with 1003 too. An NS record created at the apex was taken and listed,
and the name servers went on serving the two assigned name servers alone. The served serial moved
without any accepted change. So the client offers neither `get_soa` nor `update_soa`, keeps
`apex_ns` `NotWritable`, and has `soa_serial` `Provider` (section 11.3). What the probe did not
cover (a plan that takes the fields, a later serving of the apex NS record) is item 60.

**48.** **First apex runs of the documented writes** at Azure DNS, Route 53 and Google Cloud DNS.
Their `get_soa`, and the `update_soa` and apex NS writes of Azure DNS (keeping the zone's own
servers) and Google Cloud DNS, are from the documentation and tested against mocks only.
`live_<id>_apex` in a throwaway zone covers them when the maintainer has credentials and accepts the
cost. At Azure DNS the run also shows whether `GET …/dnsZones/{zone}` lists `properties.nameServers`
in the form the client parses (host names, with or without the trailing dot): the apex NS write
reads it after the read of the set and before its `PUT`; a plain read of the set does not (the
review of 0.5.0, S5).

Route 53 offers `get_soa` only (the review of 0.5.0, M3). No AWS document names the API action that
changes the SOA or the apex NS rrset: the Developer Guide shows only the console's "Edit" and says
"You can't delete the records that have a value of NS or SOA for Type" ("Deleting records"), which
speaks against the conditional batch of a `DELETE` as read and a `CREATE` that every other rrset is
written with; the provider's Terraform resource (`aws_route53_record`, `allow_overwrite`) changes
both with an `UPSERT`, which is not conditional, so `Expect::Matches` of the apex NS rrset and the
read an SOA update rests on would hold only within the process, which `Preconditions::Atomic` does
not say. A probe in a throwaway hosted zone answers which of the two the service takes: a batch of
the SOA's `DELETE` as read and `CREATE`, and of the apex NS set's, and an `UPSERT` of each. If the
batch is taken, `update_soa` (every field but MNAME, and the TTL) and `ApexNs::Writable` come back
with it, with `live_route53_apex` and its mock twin and stop matrix; if only `UPSERT` is, they need
a capability that states a guarantee within the process for these two writes, which is the
maintainer's decision (design section 3.6). The mock still accepts the batch (an invented rule) and
no client request depends on it.

**49.** **DNSimple apex NS records after a write.** The apex NS set is written with
`PUT …/ns_records` (Public Beta) and read from the system NS records of the listing. Whether the
records the endpoint creates come back as system records, and with which TTL, is not documented (the
example shows system records of TTL 3600). If they do not, the read of the apex set in
`src/providers/dnsimple/records.rs` changes to what the listing shows, and the mock with it. Also
not documented: whether `PUT …/ns_records` with `ns_names` alone needs the name server sets feature
(the reference lists `412` "if the account doesn't have access to the name server sets feature"),
and whether the call replaces the set or adds to it (the client checks the answer's NS records
against the names sent and answers `Error::Protocol`, `maybe_applied` true, on a difference; the
review of 0.5.0, S6). `live_dnsimple_apex` answers all three.

**50.** **Gandi default name servers.** With no NS records at `@`, the client reads the apex set
from `GET …/nameservers`, documented to return the three default servers, and its first write is a
`POST` of the rrset. The answer of that route on a real zone, with and without NS records at `@`, is
not observed; if it differs, `src/providers/gandi/records.rs` and the mock's `DEFAULT_NAME_SERVERS`
follow it. `live_gandi_apex` runs the apex steps only in a throwaway zone that already holds NS
records at `@`: in one without, the first write would create NS records at `@` that the client
cannot delete (apex NS deletes are refused), so that path prints NOT COVERED and writes nothing (the
review of 0.5.0, S7). The maintainer either provides such a zone or accepts the gap.

**51.** **EdgeCenter MNAME on a plan without the right.** Every SOA update resends `primary_server`
as read, since the zone `PUT` resends every member. Whether a plan without `can_edit_primary_ns`
refuses an update that merely resends the unchanged `primary_server` is not documented; if it does,
every SOA update on such a plan fails, and `gcore_shared/soa.rs` would leave the member out where it
is unchanged (if the API then keeps it). Nor is it known whether such a plan resets MNAME to the
default without notice: the read after the write compares only the named fields, so
`live_edgecenter_apex` step 2 prints MNAME before and after an update of another field (the review
of 0.5.0, N2). Also, as at OVHcloud (item 52): whether the provider moves a serial `update_soa`
named after the write ("serial number or a zone update timestamp"); then the read-back finds N + 1
and ends in `Rejected`, and a repeat is `InvalidInput`, and `SoaField::Serial` is withdrawn (N1).

**52.** **OVHcloud SOA endpoint.** Whether `PUT /domain/zone/{zone}/soa` is staged like the records
(the client follows it with a refresh before the read-back, which publishes whatever else is
staged); what the model's `ttl` ("Time To Live in seconds") is the TTL of; and the form of `email`
as RNAME. Neither `ttl` nor `email` is read or offered until observed (`src/providers/ovh/soa.rs`);
if the endpoint is not staged, the extra refresh can go. Also whether the refresh moves a serial
`update_soa` named after the write: then the read-back finds N + 1 and ends in `Rejected`, a repeat
is `InvalidInput`, and `SoaField::Serial` is withdrawn (the review of 0.5.0, N1).

**53.** **VK Cloud RNAME update.** `update_soa` sends `soa_admin_email` alone (`Dns_Update` has no
other member) and reads the zone back. Whether the API takes the update, in which address form it
returns the field, and whether the served SOA follows are not observed. The mapping between RNAME
and the address in `src/providers/vk_cloud/soa.rs` (RFC 1035 section 8: the first label is the local
part) changes with what is seen: in particular how the API takes an address whose local part has a
dot (`first.last@…`) and whether the served RNAME escapes it (`first\.last.`), and whether
`soa_admin_email` reads back exactly as sent. Letters, digits and `-` only in the domain labels is
the client's own restriction (the review of 0.5.0, S3), not an observation.

**54.** **reg.ru SOA times: settled by the probe and `live_regru_apex` of 2026-12-09** (decision
147). `get_soa` reads the `soa` object of `zone/get_resource_records`, and `update_soa` changes
MINIMUM through `zone/update_soa`, sending the TTL unchanged as read. Observed on the delegated test
zone, restored afterwards: the answer is the domain's entry inside a top-level `success`; MINIMUM
alone is refused (`NO_PARAM`, `error_params` `{"ttl": null}`), so the TTL must be resent and the
lost update of the zone TTL (a change of it by another writer between the read and the write is set
back; the `Regru` rustdoc and `PROVIDERS.md` say so, the review of 0.5.0, S4) stays the price of the
API; with the TTL resent as read nothing else changed. MINIMUM `1h`, `2h` and `3h` were applied and
the listing showed them at once; the name servers served them 20 to 280 s later with a serial the
provider moved (`soa_serial` `Provider`). `4h` was answered `success` and not applied, neither in
the listing nor at the name servers within 10 minutes: the read after the write reports it as
`Error::Rejected` with `maybe_applied` true, and nothing is retried. The mock follows each of these
(`dev/mock/src/regru.rs`). What remains open is item 60.

**55.** **DS writes at Cloudflare and Porkbun: settled by the probes of 2026-12-09** (decision 147).
At both a DS record at a name without an NS record was refused (Cloudflare `400`, code 9210, "DS
record must have a corresponding NS record"; Porkbun `400` with the generic
`CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`), and after an NS record at the name the same
DS was taken, read back, listed and served by every name server at once. Cloudflare takes it as
`data` (`key_tag`, `algorithm`, `digest_type`, `digest`) and lists the digest in upper case; Porkbun
as `content` `<key tag> <algorithm> <digest type> <hex>`, listed as sent. Both clients list DS among
their types since; Cloudflare's 9210 is `Error::InvalidInput` with the code, and Porkbun's client
refuses a DS create at a name where its read finds no NS record before any write (section 11.3).
`live_cloudflare_assumptions` and `live_porkbun_assumptions` write a DS set at their delegation
`sub`, delete it before the NS set, and Cloudflare's also the refusal without NS.

**56.** **New paths of the verified clients, through the client** (the review of 0.5.0, M2;
`TESTING_PROVIDERS.md`, sections 6 and 12). On 2026-12-09, at commit `0c361f704e40`, the assumptions
tests passed for Selectel v2, Yandex Cloud, Cloudflare, Porkbun and nic.ru. They exercise the kept
reading of TXT through the client, including the read-back and the response to a repeated write. At
Cloudflare and Porkbun the assumptions also cover DS. The read-only tests passed for Selectel v2,
nic.ru, Gcore, DigitalOcean, Yandex Cloud and reg.ru. The apex tests passed for Gcore, DigitalOcean,
Yandex Cloud and reg.ru (MINIMUM). The corresponding provider observations and the forms outside
their scope are recorded in items 45, 47, 54, 55 and 58 to 60. These runs precede the later changes
to the kept readers and writers and the shared client and test code. The final series passed on
2026-12-10 on commit `4bc63c8f9316` for nine providers and on `0cfb78e113e8` for Cloudflare after
its missing-record DELETE fix. The kept TXT probes at Cloudflare, Porkbun, nic.ru and Yandex Cloud,
and the apex tests at Gcore, DigitalOcean, Yandex Cloud and reg.ru, were also checked. The three
temporary zones were verified absent after cleanup. The Timeweb Cloud probe cleanup was corrected
and rerun on commit `91541371adc7`; both its initial and final listing held 29 records. Hetzner's
SOA read remains unverified against the live API.

**57.** **Google Cloud DNS serial.** `soa_serial` is `Unknown`: no source says whether the service
moves the SOA serial when records change, and whether a serial an update names reads back unchanged
(`update_soa` sends the serial as read, or the one named, in the change that deletes the SOA as
read). `live_google_cloud_apex` prints the serial before and after a record change and after an
update that names one; `soa_serial` and the rustdoc of `src/providers/google_cloud/soa.rs` follow.

**58.** **Yandex Cloud and Selectel v2: what the probes of 2026-12-09 did not cover.** At Yandex
Cloud: a stale deletion of the SOA inside `updateRecordSets` (another writer changed the SOA after
the client's read). The documentation lists "Deleted record is not found" and "Found record with
matched type and name but different TTL, value, or description" among the refusals, and a stale
deletion was observed refused for other types on 2026-12-06 (`400`, code 9), but not for the SOA;
`update_soa` relies on it to be conditional on its read, and a mock test holds the re-run after such
a refusal. Also at Yandex Cloud: whether a public zone is billed for the minutes it exists (no price
was shown; billing is per folder), which decides what a run of `live_yandex_cloud_apex` in a
throwaway zone costs. DS at Yandex Cloud and Selectel v2 was not in that round (neither client lists
the type); a DS probe at a generated delegation (`TESTING_PROVIDERS.md`, section 14, P8) would
decide whether either writes it.

**59.** **Gcore and DigitalOcean: what the probes of 2026-12-09 did not cover.** At Gcore: `contact`
and `primary_server` on a plan that lets them be changed (the form stored and served; the account
has the Free plan only), so MNAME and RNAME stay not offered, and RNAME is read only from an e-mail
address whose local part is one label (the one form seen served); whether two writes in the same
second give two serials; a create or delete of the apex NS rrset (only its replacement was tried);
the bounds of REFRESH, RETRY and EXPIRE other than REFRESH 0 (a value the provider replaces is found
by the read after the write). Whether the same holds at EdgeCenter, which shares the code and was
not probed: its capabilities still rest on its specification. At DigitalOcean: an upper bound of the
SOA `ttl`; whether a record without a TTL of its own would follow the zone file's `$TTL` (the API
gives every record a TTL, and the client always sends one); whether the domain's `ttl` member
follows the SOA record's; the absolute name `<domain>.` for a record at the apex (the probe created
NS records at `@`, which the client sends for NS there; other types at the apex keep the absolute
name, as before). DS at DigitalOcean was not in the round.

**60.** **Cloudflare, Porkbun, nic.ru and reg.ru: what the probes of 2026-12-09 did not cover.** At
Cloudflare: any SOA field taken (the account is Free; every change within the bounds was 1003),
whether a paid plan takes each field and whether `soa.ttl` then becomes the served SOA TTL, so
`get_soa` and `update_soa` stay not offered; whether the apex NS record would be served later than
15 s after its create. At Cloudflare and Porkbun: an empty string first or last in a kept record
(`"" "x"`, `"x" ""`), two in a row or with more strings around one, each refused before any write
and read as non-canonical data; two records of one joined value in other strings in one set, refused
before any write. At nic.ru: kept records of two strings whose text (joined by `" "`) is between 20
and 254 octets, and of three strings or more, served as listed by the rule that gives every
observation but not tried, so refused (decision 149 (8)); a string with a quote or a backslash near
the limit, and one string over 255 octets outside ASCII (whether the cut counts octets or
characters); and, by the same rule, the joined reading: a value the client writes in strings that
are not all of 255 octets (a cut moved back for a space or a character of several octets) gives a
record text in which a cut can fall inside a `" "`, which the name servers would serve with a space
added or the strings broken (as 254 + `x` was served with a string of one space); the joined writes
of 2026-12-08 that were served in full used cuts of exactly 255, where the rule keeps every `" "`
whole. A live run of such a value decides whether the joined writer must cut at exactly 255 octets.
At reg.ru: which values of `minimum_ttl` the API applies beyond `1h`, `2h` and `3h` (and `1d` for
`ttl`), `4h` answered `success` and dropped; whether a change of a record moves the serial.

#### Open: needs the maintainer's decision

Questions of policy or scope. None open.

#### Settled

Decided by the maintainer or settled in the code.

**6.** **TXT character-string boundaries.** Records whose meaning depends on the boundaries (DNS-SD
attribute lists) could not be written faithfully. Settled by the maintainer on 2026-12-08: a TXT
record that keeps its boundaries is a `RecordData` value of the kept reading, the joined form stays
the default, and the kept reading is offered only where it was observed live (section 4.4; section
13.3, decisions 138 and 139). In 0.5.0 Selectel v2, Yandex Cloud, Cloudflare, Porkbun, nic.ru and
RFC 2136 offer it (section 11.2; decision 147 for RFC 2136); the string forms not yet observed are
item 45, the RFC 2136 server runs item 46.

**7.** **SOA and apex NS writes** (section 3.4). Settled by the maintainer on 2026-12-08: every
provider is studied; `get_soa` and `update_soa` with a per-field capability and a read after the
write; the apex NS through `set_rrset` under `Expect::Matches` where the provider allows it; live
writes at an apex only in a throwaway zone that is not delegated, or on a local server, except the
reg.ru SOA timers (TTL and minimum) on its test zone, changed and restored (sections 3.4 and 3.10;
section 13.3, decisions 140 to 142). In 0.5.0 each provider's `get_soa`, SOA fields, serial and apex
NS are in section 11.2; at reg.ru only MINIMUM is written, since its TTL is the whole zone's
(decision 147). The observations still owed are items 48 to 53 and 56 to 60; items 46, 47, 54 and 55
were settled by the local-server runs and the probes of 2026-12-09 (decision 149).

**13.** **Typed views for more record types.** Settled by the maintainer on 2026-12-08: `Soa` and
`Sshfp` are public typed views (section 2.3; section 13.3, decision 144).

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

**23.** **RFC 2136 servers: settled in the code on 2026-12-08, by runs against three server
implementations.** The messages and the TSIG computation were verified against the mock, and the
mock cross-checked against BIND's `nsupdate` and `dig` (9.10.6, on 2026-11-15;
`tests/rfc2136_interop.rs`). On 2026-12-08 the client ran against BIND 9.20.30, Knot DNS 3.4.6 and
the PowerDNS Authoritative Server 4.9.20 with its SQLite backend (Debian 13 packages), each started
by the ignored tests of `tests/rfc2136_servers.rs` on a port of 127.0.0.1 with a synthetic zone and
keys. Agreed on all three: `check`; the zone transfer of 1500 records in several messages with
`hmac-sha256`, `hmac-sha384` and `hmac-sha512`; set, read, conditional replace, a stale expectation
and delete of A, AAAA, CNAME, MX, SRV, PTR, NS, DNAME, CAA, TLSA, SSHFP, HTTPS, SVCB and TXT rrsets;
the refusals of a TXT value or another type beside a CNAME and of a CNAME beside other data; TXT
values with each algorithm and in every form tried (empty, 255 and 1000 octets, binary, quotes, a
backslash, a semicolon, UTF-8), read back and listed byte for byte; an rrset that `dig` gets
truncated over UDP, read whole over TCP; a value of 60000 octets. What the runs found, and what
changed:

- Wildcards (the question of this item). A query for a name that does not exist is answered from the
  wildcard that covers it, and the client took that answer for records at the name: an add of the
  wildcard's value reported `AlreadyPresent` and stored nothing, its removal `RrsetDeleted`, another
  value `Appended`, `get_rrset` returned the wildcard's set and `set_rrset` with `Expect::Absent`
  failed `PreconditionFailed`; on all three servers. The three evaluate an update's prerequisites
  against the names they store, never expanded: "name is in use" for a name below a wildcard is
  NXDOMAIN. A read that finds records (or a CNAME) at the name therefore sends that prerequisite
  alone in an UPDATE that changes nothing (`Rfc2136::stored_at`), and takes NXDOMAIN to mean that
  the records were synthesized and the name holds nothing. The detection is sound for any server
  that evaluates prerequisites as RFC 2136 section 3.2 does, without DNSSEC. Its price is one more
  request for a read that finds records. A key that may query but not update gets REFUSED for it
  (PowerDNS, signed) or NOTAUTH without a TSIG record (Knot DNS); either, and NOTIMP, leaves the
  read as it was, so with such a key a wildcard's answer cannot be told from records at the name
  (BIND answers the probe of such a key as for any key).
- BADTIME (RFC 8945 section 5.2.3). BIND and Knot DNS sign it with a full MAC over the request MAC,
  Time Signed copied from the request and the server's time in Other Data, which the client verifies
  (`Error::Auth` naming BADTIME). PowerDNS answers it NOTAUTH without a TSIG record.
- Unsigned refusals. Knot DNS answers an unknown key name, a key of another algorithm and a key its
  ACL does not list NOTAUTH without a TSIG record, an update of a zone it does not serve NOTAUTH and
  a query of one REFUSED without one; PowerDNS answers every TSIG failure so (NOTAUTH to a query or
  a transfer, REFUSED to an update), and a transfer its metadata does not allow NOTAUTH without one.
  The client reported all of them as `Error::Protocol`. It now reports an unsigned NOTAUTH or
  REFUSED as `Error::Auth` with a text that names every cause, unverified as the unsigned BADKEY and
  BADSIG are (a write answered so says `maybe_applied`), and never as a success, "not present" or
  the blind path. `check` reports a zone answered so as not found, is `Error::Auth` when no zone got
  a signed answer, and without zones says `credentials_verified` false when the query for the root
  is answered so (Knot DNS does, whatever the key).
- BIND refuses an update that adds an MX whose target inside the zone has no address record
  (REFUSED; Knot DNS and PowerDNS store it). The text of `Error::Forbidden` now names the server's
  checks of the zone next to its update policy.

What remains, by the nature of the protocol: `check` cannot see an update policy that grants the key
nothing in the zone (BIND answers its prerequisite-only update NOERROR for such a key); an unsigned
refusal cannot be verified and does not say which cause it is; the runs do not make the provider
verified against a live API, which only the maintainer decides (`PROVIDERS.md`).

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
