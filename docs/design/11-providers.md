# zonewright design: Providers

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 11. Providers

`PROVIDERS.md` remains the list of providers and of what is implemented and verified. The tables
here record what each API is like and what this design plans on it. "Earlier version proven live"
repeats the note of `PROVIDERS.md`; it does not make a client verified. Which clients are verified,
and what each live run covered, is recorded in `PROVIDERS.md` only.

### 11.1 API facts

| ID              | Authentication                                                                                | Native unit                                                                                  | Zone listing                                               | `txt_values`                                               | `preconditions`                 | Provider-side operations         |
| --------------- | --------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | ---------------------------------------------------------- | ------------------------------- | -------------------------------- |
| `acme_dns`      | `X-Api-User` and `X-Api-Key` headers of a registration                                        | two rotating TXT values per registration                                                     | no                                                         | `Rotating`                                                 | —                               | no                               |
| `azure_dns`     | OAuth 2.0 client credentials (service principal with a client secret), bearer token           | record set addressed by zone, type and relative name, replaced whole under its etag          | yes (public zones of one resource group)                   | `Conditional`                                              | `Atomic`                        | no                               |
| `beget`         | login and API password in the form body of every POST                                         | the TXT set of one name, replaced whole                                                      | yes                                                        | `ReadThenWrite`                                            | `ReadThenWrite`                 | no                               |
| `cloud_ru`      | access key exchanged for a bearer token (1 h)                                                 | one record per name and type holding a list of values                                        | yes                                                        | `ReadThenWrite` (re-read before the write)                 | `ReadThenWrite`                 | yes                              |
| `cloudflare`    | static bearer API token                                                                       | individual record with an ID                                                                 | yes (active zones)                                         | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `desec`         | static token, `Authorization: Token`                                                          | rrset addressed by zone, subname and type                                                    | yes                                                        | `ReadThenWrite`                                            | `ReadThenWrite`                 | no                               |
| `digitalocean`  | static bearer token                                                                           | individual record with an ID                                                                 | yes                                                        | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `dnsimple`      | static bearer API access token (account token; a user token with `account_id`)                | individual record with an ID                                                                 | yes                                                        | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `edgecenter`    | permanent API token, `Authorization: APIKey`                                                  | rrset addressed by zone, name and type, replaced whole                                       | yes                                                        | `ReadThenWrite`                                            | `ReadThenWrite`                 | no                               |
| `gandi`         | static personal access token, `Authorization: Bearer` (the deprecated API key is not offered) | rrset addressed by domain, relative name and type, with value-level add and remove (`PATCH`) | yes (personal organization, or the one `sharing_id` names) | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `gcore`         | permanent API token, `Authorization: APIKey`                                                  | rrset addressed by zone, name and type, replaced whole                                       | yes                                                        | `ReadThenWrite`                                            | `ReadThenWrite`                 | no                               |
| `godaddy`       | personal access token, `Authorization: Bearer`                                                | individual record with a stable ID                                                           | no                                                         | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `google_cloud`  | service account key, RS256 JWT exchanged for an OAuth 2.0 access token                        | rrset addressed by name and type, changed by an atomic change (`deletions` and `additions`)  | yes (public managed zones of the project)                  | `Conditional`                                              | `Atomic`                        | yes (change `pending` to `done`) |
| `hetzner`       | static bearer project token (Cloud API, not the legacy DNS API)                               | rrset with value-level add and remove actions                                                | yes (primary zones)                                        | `PerValue`                                                 | `ReadThenWrite`                 | yes (actions)                    |
| `nicru`         | OAuth 2 password grant, bearer token                                                          | individual record with an ID, staged until a zone-wide commit                                | yes                                                        | `PerValue` (a zone with foreign staged changes is refused) | `ReadThenWrite`                 | no                               |
| `ovh`           | application key, application secret and consumer key; every request signed (SHA-1)            | individual record with an ID, staged until a zone-wide refresh                               | yes                                                        | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `porkbun`       | API key and secret API key: in the JSON body of every write, in headers on every read         | individual record with an ID                                                                 | yes (every domain of the account)                          | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `regru`         | user name and API password in every form POST; optional client certificate                    | individual record without an ID                                                              | no                                                         | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `rfc2136`       | TSIG (HMAC-SHA-256, -384 or -512) on every message, DNS over TCP                              | individual RR                                                                                | no (the protocol has none)                                 | `PerValue`                                                 | `Atomic` (update prerequisites) | no                               |
| `route53`       | AWS Signature Version 4; optional session token                                               | rrset, changed by an atomic change batch                                                     | yes (public zones)                                         | `Conditional`                                              | `Atomic`                        | yes (`INSYNC`)                   |
| `selectel_v2`   | Keystone password exchanged for an `X-Auth-Token` (24 h)                                      | rrset with an ID                                                                             | yes (own project, enabled zones)                           | `ReadThenWrite`                                            | `ReadThenWrite`                 | no                               |
| `timeweb_cloud` | static bearer token                                                                           | individual record with an ID                                                                 | yes                                                        | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `vk_cloud`      | Keystone password exchanged for an `X-Auth-Token`                                             | individual record with an ID, on paths of its own for each type                              | yes                                                        | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `yandex_360`    | static OAuth token                                                                            | individual record with an ID                                                                 | yes (domains delegated to Yandex)                          | `PerValue`                                                 | `ReadThenWrite`                 | no                               |
| `yandex_cloud`  | service-account key, PS256 JWT exchanged for an IAM token (≤ 12 h)                            | rrset addressed by name and type                                                             | yes (public zones of the folder)                           | `Conditional`                                              | `Atomic`                        | yes (operations)                 |

`txt_values` and `preconditions` are the capability values of section 2.5; what they mean for a
concurrent writer outside the process is in sections 3.5 and 3.4. `preconditions` matters only for
providers with record-level operations; for Beget, which has none in this crate, it is listed as
what the provider's API allows. For acme-dns it has no meaning (the field holds `ReadThenWrite`).

### 11.2 Support in this version

"TXT only until established" means: the record-level operations stay unsupported for this provider
until its record-level API (endpoints, the shape of each record type, TTL rules) has been taken from
the provider's documentation or observed against the live API, as hard rule 3 requires. Nothing in
this table is a guess about such an API.

| ID              | TXT values                                                                                                                 | Record level                                                                                                               | Record types (record level)                                                                           | Default `ttl` setting | Default propagation timeout | TXT dialect, read / write                                                                                    | Source of API knowledge                                                                                    |
| --------------- | -------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | --------------------- | --------------------------- | ------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| `acme_dns`      | add only; plain values                                                                                                     | impossible: the API has no read, no delete and nothing but TXT                                                             | —                                                                                                     | not settable          | 60 s                        | none / Raw                                                                                                   | acme-dns README and server source                                                                          |
| `azure_dns`     | yes; strings of printable ASCII without `"` and `\`                                                                        | list, get, set, delete; alias record sets are skipped and refused                                                          | A, AAAA, CAA, CNAME, MX, NS, PTR, SOA (read only), SRV, TXT                                           | 60                    | 120 s                       | strings of a record / strings, split at 255 octets                                                           | Azure DNS REST API reference (2018-05-01), Microsoft identity platform documentation, lego                 |
| `beget`         | yes; plain values                                                                                                          | TXT only until established (the write form of the A and MX records a write must repeat)                                    | —                                                                                                     | 300                   | —                           | Auto / Raw                                                                                                   | Beget.API documentation, lego. Whether the API accepts POST is unconfirmed (section 13.4)                  |
| `cloud_ru`      | yes; plain values                                                                                                          | list, get, set, delete; GSLB records are skipped and refused                                                               | A, AAAA, CAA, CNAME, MX, NS, SPF, SRV, TXT                                                            | 60                    | —                           | Auto / Raw                                                                                                   | Evolution DNS OpenAPI specification and documentation                                                      |
| `cloudflare`    | yes                                                                                                                        | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CAA, CNAME, DS, HTTPS, MX, NS, PTR, SRV, SSHFP, SVCB, TLSA, TXT                              | 120                   | 120 s                       | Auto / Presentation                                                                                          | Cloudflare API v4 documentation, lego                                                                      |
| `desec`         | yes; any value                                                                                                             | list, get, set, delete                                                                                                     | A, AAAA, CAA, CNAME, DNAME, HTTPS, MX, NS, PTR, SRV, SSHFP, SVCB, TLSA, TXT                           | 3600                  | 120 s                       | Presentation (quoted, with the documented escapes) / Presentation                                            | deSEC API documentation, lego                                                                              |
| `digitalocean`  | yes                                                                                                                        | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CAA, CNAME, MX, NS, SOA (read only), SRV, TXT                                                | 30                    | 300 s                       | Raw / Raw                                                                                                    | DigitalOcean API v2 reference, lego                                                                        |
| `dnsimple`      | yes; plain values                                                                                                          | list, get, set, delete (several requests per set); system records and regional records are refused                         | A, AAAA, CAA, CNAME, MX, NS, SOA (read only), SRV, TXT                                                | 120                   | 60 s                        | Auto / Raw                                                                                                   | DNSimple API v2 reference and OpenAPI description, support articles, lego, dns-update, dnsimple-go         |
| `edgecenter`    | yes; plain values                                                                                                          | list, get, set, delete; dynamic rrsets are skipped and refused                                                             | A, AAAA, CAA, CNAME, MX, NS, SOA (read only), SRV, TXT                                                | 300                   | 360 s                       | Raw / Raw                                                                                                    | EdgeCenter API description and SDK, lego                                                                   |
| `gandi`         | yes; values the record level can write (one string of 1 to 255 printable ASCII characters without `"` and `\`)             | list, get, set, delete                                                                                                     | A, AAAA, CNAME, MX, NS, SRV, TXT                                                                      | 300                   | 1200 s                      | Auto / Presentation                                                                                          | Gandi LiveDNS API reference, lego, dns-update                                                              |
| `gcore`         | yes; any UTF-8 value of up to 4000 characters                                                                              | list, get, set, delete; dynamic rrsets are skipped and refused                                                             | A, AAAA, CAA, CNAME, DS, HTTPS, MX, NS, PTR, SRV, SVCB, TXT                                           | 300                   | 360 s                       | One string with backslash escapes (observed) / the same                                                      | Gcore DNS API reference and description, lego, dns-update                                                  |
| `godaddy`       | yes; plain values                                                                                                          | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CAA, CNAME, MX, NS (read only), SRV, TXT                                                     | 600                   | —                           | Raw / Raw                                                                                                    | GoDaddy Domains v3 DNS guide and OpenAPI specification                                                     |
| `google_cloud`  | yes; plain values                                                                                                          | list, get, set, delete; routing-policy and signed rrsets are skipped and refused                                           | A, AAAA, CAA, CNAME, MX, NS, SOA (read only), SRV, TLSA, TXT                                          | 120                   | 180 s                       | Presentation (quoted strings or one unquoted string) / Presentation                                          | Cloud DNS API v1 reference and discovery document, Google OAuth 2.0 service account page, lego, dns-update |
| `hetzner`       | yes; plain values                                                                                                          | list, get, set, delete (a TTL change of an existing set is a second request)                                               | A, AAAA, CNAME, MX, NS, PTR, SOA (read only), SRV, TLSA, TXT                                          | 60                    | 120 s                       | Auto / Presentation                                                                                          | Hetzner Cloud API reference, lego, hcloud-go schema                                                        |
| `nicru`         | yes; UTF-8 text of at most 32000 octets without C0 controls or DEL, not empty, no space at the end, no two spaces in a row | list, get, set, delete; one commit per operation                                                                           | A, AAAA, CAA, CNAME, DNAME, MX, NS, PTR, SOA (read only), SRV, TXT                                    | 30                    | 1200 s                      | Raw / Raw                                                                                                    | the provider's request description (2013, read in the Internet Archive copy), lego                         |
| `ovh`           | yes; plain values                                                                                                          | list, get, set, delete (several requests per set); one refresh per operation, and before a read while one is owed          | A, AAAA, CAA, CNAME, MX, NS, SRV, TLSA, TXT                                                           | 120                   | 60 s                        | Auto / Raw                                                                                                   | the provider's API schema, go-ovh, the provider's guides and Terraform provider, lego, dns-update          |
| `porkbun`       | yes                                                                                                                        | list, get, set, delete (several requests per set; a change of only the priority of an MX or SRV value is an edit in place) | A, AAAA, CAA, CNAME, DS, HTTPS, MX, NS, SRV, SSHFP, SVCB, TLSA, TXT                                   | 600                   | 600 s                       | Auto, unquoted with escapes / Presentation                                                                   | Porkbun API v3 OpenAPI description and knowledge base, lego, dns-update, observed                          |
| `regru`         | yes; printable ASCII with spaces, without `\`, no space at either end, no `"` at both ends                                 | list, get, set, delete for A, AAAA, CAA, CNAME, MX, NS, SRV, TXT (several requests per set); get for HTTPS                 | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT; HTTPS read only                                                | not settable          | 600 s                       | Auto / Raw                                                                                                   | reg.ru API 2 documentation, lego; live runs of 2026-12-06                                                  |
| `rfc2136`       | yes                                                                                                                        | list by zone transfer (AXFR), get, set, delete with server-checked prerequisites                                           | any type with a wire form; SOA read only                                                              | 60                    | —                           | wire format                                                                                                  | RFC 2136, RFC 8945, RFC 5936, RFC 7766, RFC 1035                                                           |
| `route53`       | yes; plain values                                                                                                          | list, get, set, delete; alias and routing-policy sets are skipped and refused                                              | A, AAAA, CAA, CNAME, DS, HTTPS, MX, NAPTR, NS, PTR, SOA (read only), SPF, SRV, SSHFP, SVCB, TLSA, TXT | 60                    | 120 s                       | quoted strings with the documented octal escapes, or one unquoted word / Presentation                        | Amazon Route 53 API reference, lego                                                                        |
| `selectel_v2`   | yes                                                                                                                        | list, get, set, delete                                                                                                     | A, AAAA, ALIAS, CAA, CNAME, DNAME, HTTPS, MX, NS, SOA (read only), SRV, SSHFP, SVCB, TXT              | 60                    | —                           | Presentation, quoted content only / Presentation                                                             | Selectel DNS API v2 and authorization documentation, live runs of 2026-11-15 and 2026-12-06                |
| `timeweb_cloud` | yes; printable ASCII without `"` and `\`, no space at either end, no two spaces in a row                                   | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CNAME, MX, SRV, TXT                                                                          | 600                   | 1860 s                      | Auto / Raw                                                                                                   | the public API description (OpenAPI document), lego                                                        |
| `vk_cloud`      | yes; plain values                                                                                                          | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CNAME, MX, NS, SRV, TXT                                                                      | 60                    | —                           | Auto / Raw                                                                                                   | the provider's published API description, lego                                                             |
| `yandex_360`    | yes; values the API stores unchanged (section 11.3)                                                                        | list, get, set, delete (several requests per set)                                                                          | A, AAAA, CAA, CNAME, MX, NS, SRV, TXT                                                                 | 300                   | 3360 s                      | escapes without quotes (section 11.3) / Raw                                                                  | Yandex 360 API documentation, lego, live run of 2026-12-06                                                 |
| `yandex_cloud`  | yes                                                                                                                        | list, get, set, delete                                                                                                     | A, AAAA, ANAME, CAA, CNAME, HTTPS, MX, NS, PTR, SOA (read only), SRV, SVCB, TLSA, TXT                 | 60                    | —                           | master-file strings / Raw for a plain TXT value without `;`, `(`, `)`, else and at record level Presentation | Yandex Cloud DNS, IAM and Operation API documentation, lego; the live API observed on 2026-12-06           |

Notes on the table:

- "plain values" is `Capabilities::txt_plain_only` and concerns the TXT value operations. It is
  lifted per provider when the encoding of other values is established.
- At record level, Selectel v2, Yandex Cloud, Cloudflare and Hetzner write TXT as quoted chunks of
  at most 255 octets. For Selectel v2 and Yandex Cloud the earlier record-level implementation
  establishes that form for printable ASCII without `"` and `\` (SPF, DKIM, DMARC and similar values
  of any length). A value that would need an escape is refused with `InvalidInput` until the
  provider's handling of escapes is established; Hetzner still refuses one, and the three others
  write it (below for Selectel v2 and Cloudflare, at the end of this note for Yandex Cloud). At
  Selectel v2 the handling is established: the live API accepts content with `\"`, `\\` and `\DDD`
  and its name servers serve the octets the text denotes (observed on 2026-12-06), so that client
  writes every TXT value as its canonical text, at record level and in the TXT value operations,
  whose `txt_plain_only` is false. At Cloudflare it is too (observed on 2026-12-06 to 2026-12-08,
  section 11.3): that client writes every TXT value as its canonical text at both levels and refuses
  only an empty value, which the API refuses. Route 53 writes quoted strings with its documented
  octal escapes and `\"`; a TXT value with a backslash is not sent. It reads TXT text by one rule at
  record level and in the TXT value operations (section 4.4). Cloud.ru writes the text itself and
  refuses values that would need an escape. Yandex 360 writes the text itself at both levels and
  refuses only what its API changes or cannot state back (observed on 2026-12-06, section 11.3).
  DigitalOcean writes the text itself at both levels, quotes included, and refuses a backslash and
  an empty value, which its API refuses, and control characters, which it does not serve as stored
  (observed on 2026-12-06 and 2026-12-07, section 11.3). VK Cloud, DNSimple and OVHcloud write plain
  values only (`Txt::is_plain`), as their TXT value operations do. Porkbun writes every TXT value as
  its canonical text at both levels and refuses only the values whose handling was not observed
  (observed on 2026-12-07, section 11.3). reg.ru writes, at both levels, the text itself: printable
  ASCII without `\`, with neither a `"` nor a space at either end, of any length (observed on
  2026-12-06, section 11.3). Timeweb Cloud writes, at both levels, the text itself: printable ASCII
  without `"` and `\`, with no space at either end and no two spaces in a row, of any length
  (observed on 2026-12-06, section 11.3). Gcore writes, at both levels, a TXT value as one string
  with `\` and `"` escaped and control octets as `\DDD` (NUL included), UTF-8 as it is, the empty
  value included, and refuses data that is not UTF-8 and a string of more than 4000 characters,
  which the API refuses (observed on 2026-12-07, open point 31). EdgeCenter writes a TXT value as
  one string of printable ASCII without `"` and `\`, spaces inside it included (not at its ends), at
  record level, and only plain values in its TXT value operations; the space is assumed from Gcore's
  record guide, and Gcore's escapes are not assumed to hold there (open point 32). Gandi writes one
  quoted string of at most 255 printable ASCII octets, and Azure DNS strings of at most 255 octets,
  with no `"` or `\` in either; Google Cloud DNS writes quoted strings and refuses a value that
  needs an escape; deSEC writes the documented presentation-format escapes, so any bytes. At Yandex
  Cloud the handling of escapes is established too (observed on 2026-12-06, the note on Yandex Cloud
  below), and that client writes every TXT value as its canonical text at record level.
- TLSA is absent from the record types of Selectel v2 because its API does not accept it. Yandex
  Cloud's documentation does not list TLSA either, but the live API accepted a TLSA record set
  (observed on 2026-12-06), so that client reads and writes it. SOA is read only at record level
  wherever a provider lists it (`set_rrset` and `delete_rrset` of the SOA are
  `UnsupportedRecordType`); the SOA is read and changed through `get_soa` and `update_soa` where the
  record-level extras below offer them, and the NS rrset at the apex is written only where `apex_ns`
  allows (section 3.4).
- Yandex Cloud reads TXT by one rule at both levels, the master-file format the TXT section of its
  documentation names: strings separated by whitespace, each quoted (with the escapes of RFC 1035)
  or unquoted, joined into one value, so `"ab" "c"`, `ab c` and `abc` all hold `abc`. The live API
  and its name servers were observed on 2026-12-06 to work that way (section 13.4, item 26): a
  `data` element is stored and listed as sent, quoted or not, except that a string of more than 255
  octets is split (`"<255>" "<45>"`, and `<255> <45>` for an unquoted word), and the name servers
  serve unquoted `two words` as the two strings `"two"` and `"words"`, quoted strings as the octets
  they denote with `\"`, `\\` and `\DDD` decoded, and of unquoted `a;b`, `v=DKIM1; k=rsa; p=abc` and
  `(paren)` only `"a"`, `"v=DKIM1"` and `"paren"`. Text outside ASCII in `data` is refused (`400`),
  quoted or not, and so are two equal elements. So unquoted text with spaces reads as the strings
  the servers serve (`two words` as the value `twowords`, never as `two words`), and the split forms
  read as the one long value that was written. Data the rule leaves undecided (an unquoted string
  with `;`, `(` or `)`, strings not separated by whitespace, an unterminated quote, text outside
  ASCII) is non-canonical data at record level and never a value of the client's in the value
  operations: for the unquoted forms with `;` or parentheses the servers serve only a fragment of
  what was stored, the client does not rebuild the comment and grouping rules from three samples,
  and a reader must never be given as canonical a value that differs from what DNS serves. At record
  level the client writes the canonical text, quoted chunks of at most 255 octets with the escapes
  `\"`, `\\` and `\DDD`. The value operations write a plain value unquoted, as the version proven
  live did, except one with `;`, `(` or `)`, and every other value as the canonical text;
  `txt_plain_only` is false. What each level writes reads back as the same value at both levels. The
  same page's ANAME section shows unquoted TXT with spaces and `;`, which the TXT section's rule
  reads as several strings and a comment; the client follows the TXT section, as the name servers
  do.
- Selectel v2 reads TXT by one rule at both levels: content that starts with `"` is read by the
  strict presentation parser in the provider reading of section 4.1 (one quoted string or several,
  with or without whitespace between them), anything else (unquoted, mixed or unterminated content)
  is non-canonical data at record level and never a value of the client's in the value operations,
  since its sources show TXT content only "wrapped in `\"`" and the live API refuses to store
  unquoted content (`422`, observed on 2026-12-06). Quoted content the API lists back as another
  writer sent it, raw UTF-8 inside the quotes or one string longer than 255 octets, reads as the
  value the client writes with `\DDD` escapes and in strings of 255 octets.
- Selectel v2 writes HTTPS and SVCB in the API's own spelling, not as canonical text. The live API
  takes exactly that spelling and names it when it refuses another (observed on 2026-12-06):
  parameters in key order (`1 . port=443 alpn=h2` is answered `422`, "Not in expected format (parsed
  as '1 . alpn=h2 port=443')"), the `alpn` value unquoted (`alpn="h2"` is refused, `alpn=h2,h3` and
  `alpn=http/1.1,h2` are accepted), the `ech` and `keyNNNNN` values quoted (`ech=<base64>` is
  refused with "parsed as '1 . ech="<base64>"'"). Accepted as sent and served: a value without
  parameters, the target `.`, alias mode, `mandatory=alpn`, `port`, one and two `ipv4hint`
  addresses, `ipv6hint`. The client writes `<priority> <target>` and, in service mode, `mandatory`,
  `alpn` (identifiers of ASCII letters, digits, `/` and `.`), `no-default-alpn`, `port`, `ipv4hint`,
  `ech`, `ipv6hint` and `keyNNNNN` (a value of ASCII letters and digits). Three of these were first
  known only from the spelling the API stated in a refusal: `no-default-alpn` after `alpn`, the
  quoted `ech` value and the quoted `keyNNNNN` value. The live test of 2026-12-06 wrote each through
  the client; the API accepted it, listed it as sent and the name servers served it, as the
  spellings the API stated for quoted TXT, names with the dot and `1 . alpn=h2` were each accepted
  when sent. Every other value (another character in an `alpn` identifier or a `keyNNNNN` value, a
  `mandatory` list that names a `keyNNNNN`, parameters in alias mode) is `InvalidInput` after the
  read and before any write, and one the rrset already holds is written back as the API returned it.
  DNAME is written as its canonical text, and so is CAA, whose value the API accepted and served
  with `\"` inside the quotes. A name with a label that needs an escape was not observed and is not
  sent.
- Every provider whose API allows it has record-level operations. Beget waits until the write form
  of the A and MX records is established: a write at a name must repeat them or deletes them
  (section 11.3, section 13.4 item 20).

Record-level extras of 0.5.0 (decisions 139 to 142 and 147): the kept reading of TXT
(`txt_boundaries`), `get_soa`, the fields `update_soa` changes (`soa_fields`; `*` marks a field in
`soa_fields_by_plan`), who moves the serial (`soa_serial`) and the apex NS write (`apex_ns`). The
reasons are in each provider's paragraph of section 11.3 and next to the values in its `meta.rs`;
the conformance test holds `meta.rs` to the same list (`EXTRAS` in `tests/conformance.rs`).

| ID              | TXT strings         | `get_soa` | `soa_fields`                                                 | `soa_serial`  | `apex_ns`                        |
| --------------- | ------------------- | --------- | ------------------------------------------------------------ | ------------- | -------------------------------- |
| `acme_dns`      | `NotKept`           | no        | —                                                            | `Unknown`     | `NotWritable`                    |
| `azure_dns`     | `NotKept`           | yes       | Rname, Serial, Refresh, Retry, Expire, Minimum, Ttl          | `Application` | `WritableKeepingProviderServers` |
| `beget`         | `NotKept`           | no        | —                                                            | `Unknown`     | `NotWritable`                    |
| `cloud_ru`      | `NotKept`           | no        | —                                                            | `Provider`    | `NotWritable`                    |
| `cloudflare`    | `Kept`              | no        | —                                                            | `Provider`    | `NotWritable`                    |
| `desec`         | `NotKept`           | no        | —                                                            | `Provider`    | `NotWritable`                    |
| `digitalocean`  | `NotKept`           | yes       | Minimum, Ttl (together)                                      | `Provider`    | `Writable`                       |
| `dnsimple`      | `NotKept`           | yes       | —                                                            | `Provider`    | `Writable`                       |
| `edgecenter`    | `NotKept`           | yes       | Mname\*, Serial, Refresh, Retry, Expire, Minimum             | `Unknown`     | `NotWritable`                    |
| `gandi`         | `NotKept`           | no        | —                                                            | `Unknown`     | `Writable`                       |
| `gcore`         | `NotKept`           | yes       | Refresh, Retry, Expire, Minimum, Ttl (the last two together) | `Provider`    | `Writable`                       |
| `godaddy`       | `NotKept`           | yes       | —                                                            | `Unknown`     | `NotWritable`                    |
| `google_cloud`  | `NotKept`           | yes       | Rname, Serial, Refresh, Retry, Expire, Minimum, Ttl          | `Unknown`     | `NotWritable`                    |
| `hetzner`       | `NotKept`           | yes       | —                                                            | `Provider`    | `NotWritable`                    |
| `nicru`         | `Kept`, with limits | yes       | —                                                            | `Unknown`     | `NotWritable`                    |
| `ovh`           | `NotKept`           | yes       | Mname, Serial, Refresh, Expire, Minimum                      | `Unknown`     | `NotWritable`                    |
| `porkbun`       | `Kept`              | no        | —                                                            | `Unknown`     | `NotWritable`                    |
| `regru`         | `NotKept`           | yes       | Minimum                                                      | `Provider`    | `NotWritable`                    |
| `rfc2136`       | `Kept`              | yes       | Mname, Rname, Serial, Refresh, Retry, Expire, Minimum        | `Unknown`     | `Writable`                       |
| `route53`       | `NotKept`           | yes       | —                                                            | `Application` | `NotWritable`                    |
| `selectel_v2`   | `Kept`              | yes       | —                                                            | `Provider`    | `NotWritable`                    |
| `timeweb_cloud` | `NotKept`           | no        | —                                                            | `Provider`    | `NotWritable`                    |
| `vk_cloud`      | `NotKept`           | yes       | Rname                                                        | `Unknown`     | `NotWritable`                    |
| `yandex_360`    | `NotKept`           | no        | —                                                            | `Unknown`     | `NotWritable`                    |
| `yandex_cloud`  | `Kept`              | yes       | all eight                                                    | `Application` | `Writable`                       |

Notes on the extras:

- `update_soa` is offered exactly where `soa_fields` is not empty; a field outside it is
  `Error::Unsupported` (part `SoaField`) before any request. `get_soa` is offered wherever
  `update_soa` is, and also where the SOA is a listed record without a documented write (Selectel
  v2, nic.ru, Hetzner, DNSimple) or without a documented conditional write (Route 53, whose
  `update_soa` and apex NS write wait for a live run, section 13.4 item 48).
- "(together)": one member of the provider's API sets MINIMUM and the TTL of the SOA rrset at once
  (Gcore's `nx_ttl`, DigitalOcean's SOA record `ttl`, observed on 2026-12-09), so `update_soa` takes
  the two only together, with one value; an update naming one alone is `Error::InvalidInput` before
  any request (decision 149). The capabilities list both fields, since the struct has no way to
  state a pair, and the rustdoc of `Capabilities::soa_fields` and of `Provider::update_soa` says
  that such a pair exists. At DigitalOcean the same member also sets the zone file's `$TTL`, which
  no record the API lists follows (every record carries a TTL of its own).
- `Kept` rests on live observations of the strings stored, listed and served (decision 139), with
  the forms not yet seen refused (item 45); RFC 2136's rests on the protocol and on the runs against
  BIND, Knot DNS and PowerDNS of 2026-12-09 (decision 147, item 46). Azure DNS, Google Cloud DNS,
  Route 53, deSEC, Hetzner and Gandi carry strings in their API's own format and stay `NotKept`
  until a first live run shows how they store and serve them.
- reg.ru offers MINIMUM and not the TTL: the TTL of its `zone/update_soa` is the TTL of every record
  of the zone (decision 147). The request carries both times, so the TTL is resent as read and
  without a condition: a change of it by another writer between the read and the write is set back.
  The API requires the TTL in the request, and answers `success` for some values of MINIMUM it does
  not apply (`4h`, observed on 2026-12-09), which the read after the write reports as
  `Error::Rejected`.
- DS is written where the record types above list it: Cloudflare, Gcore, Porkbun, Route 53 and
  RFC 2136. Cloudflare and Porkbun take it only at a name with an NS rrset (observed on 2026-12-09);
  Cloudflare's refusal elsewhere (code 9210) is `Error::InvalidInput`, and Porkbun's client refuses
  such a create itself before any write, since its read sees every record at the name and the API's
  refusal names no reason.

### 11.3 Provider-specific design points

Settings and credentials keep the key names of the earlier TXT-only implementation, with these
differences:

- Every provider: the application-owned key for a propagation timeout is not a setting of the crate.
  The provider's recommendation is `ProviderMeta::default_propagation_timeout`.
- `selectel_v2`: the project is given by exactly one of `project_id` and `project_name` (Keystone
  scope by ID, or by name within the account's domain), because the two earlier implementations each
  used one form.
- `yandex_cloud`: `folder_id` becomes optional and `zone_ids` (an object mapping zone names to zone
  IDs) is added; at least one of them is required. A configured zone ID is verified against the
  zone's name before first use and serves accounts whose role is granted on a zone rather than on
  the folder. Zones without a configured ID are looked up in the folder; of several zones with the
  same name only a public one is used, and two public ones are `Error::Config`.
- `rfc2136`: `max_transfer_mib` is added, the size limit of a zone transfer (below).

Behavior that the design fixes because the generic sections cannot:

- `godaddy`. Domains v3 uses a bearer PAT and individual records with stable `recordId` values. The
  list is paginated, with a page size of at most 100. A named zone is needed for a connection check:
  the registrations listing is not a listing of hosted DNS zones. TTL is 600 to 86400 seconds. Each
  rrset replacement can require multiple writes and has no atomic precondition. A POST with an
  uncertain outcome is not automatically replayed because it could create a duplicate; the caller
  must read the zone before retrying. An authenticated live SOA-filtered listing returned an SOA
  placeholder with empty data and no SOA fields beyond TTL, initially causing a parse failure.
  `get_soa` exposes that placeholder's TTL only; record listing skips it. If the API supplies full
  standard SOA RDATA, `get_soa` reads it; malformed nonempty data is a protocol error. No SOA rrset
  is exposed; SOA is not written. NS is read only: live attempts to write it returned
  `INVALID_ENUM_VALUE`. The implementation is based on the
  [DNS guide](https://developer.godaddy.com/docs/api-users/domains/manage/dns) and Domains v3
  OpenAPI description; the final live series passed (section 13.4, item 61). TXT writes accept 1–256
  bytes of printable ASCII or tab, excluding values wrapped in double quotes; boundaries are not
  kept. Live probes found outer quotes stripped and 256-byte values served as strings of 255 and 1
  bytes; empty and one non-ASCII value were refused. Longer values and other control or binary bytes
  were not covered. On read an outer quote pair is stripped to reflect the served bytes. See the
  [evidence record](../verification/0.5.1.md).

- `acme_dns`. The server keeps the two most recent values of a registration and has no read. A value
  sent while it is already in one slot overwrites the other slot, so a needless repeat can displace
  a live neighbor (the wildcard and the base name of one certificate share a challenge name). The
  client therefore keeps, in `Context`, per server URL and name, at most two values this process
  sent, each with the time of the send and whether it was confirmed (a 2xx answer) or had an unknown
  outcome (timeout, connection lost, 5xx). An entry is forgotten 15 minutes after it was recorded,
  when a third value for the name displaces the oldest, and on a definite refusal of its send; the
  memory holds at most 1024 names and drops the least recently used. `add_txt_value` behaves as
  follows. A value with a live confirmed entry is not sent again. A value with a live unconfirmed
  entry is sent again only if the name has no other live entry. Anything else is sent. Every one of
  these paths returns `AddOutcome::Accepted`, the two that send nothing included: the client cannot
  observe the server, another writer may have displaced the value since, and `AlreadyPresent` would
  claim knowledge it does not have. A send that displaces a remembered live value is logged at
  `WARN`. Sends to one name in one `Context` are at least 1.1 s apart: the server stamps an update
  with whole seconds and overwrites the row with the oldest stamp, with no tie-breaker
  (`pkg/database/db.go`), so two sends within one second could overwrite either row and the memory
  would believe the wrong value displaced. A later send waits for the pace (a second value for a
  name, as for a wildcard and the base name of one certificate, takes about 1.1 s more); another
  writer to the registration is not paced. The name must equal the `fulldomain` of a configured
  registration, and the value must be 43 characters of the base64url alphabet, the only thing the
  server accepts; otherwise `Error::InvalidInput`, before any request.
- `beget`. A write happens only after a complete read whose answer names the requested name. A name
  that holds records of other types is refused (`Error::Rejected`) for both add and remove, because
  a write that omits them deletes them: a report in lego's issue tracker (issue 2774, 2025-12-30)
  quotes the provider's support saying that all existing A, MX and TXT records of the name must be
  sent "in their entirety, otherwise the rest will be deleted", and the write spelling of A and MX
  records is not documented. The client therefore writes TXT only and only at names that hold
  nothing but TXT. An outside writer's A or MX record added between the client's read and its write
  is lost; this is part of open point 14. A name holds at most 10 TXT records, the API's limit per
  type; a larger set is `InvalidInput`. Credentials go in the POST body, never in the query string.
  An answer whose `records` key is missing or `null` is `Error::Protocol` with nothing written,
  although lego's test answer for an empty name has no such key (open point 29).
- `cloud_ru`. More than one TXT record for a name is `Error::Protocol`. A record marked read-only is
  `Error::Rejected`. A zone marked read-only is left out of `list_zones`, is reported by `check` as
  not found with a detail, and every operation on it, reads included, is `Error::Rejected`. A list
  field absent from a listing page is an empty page (the provider's API description does not mark it
  required, and Proto3 JSON omits empty repeated fields); a list given as `null` or as a non-array,
  or a non-string page token, is `Error::Protocol`. A record name without a trailing dot that can be
  read both as relative to the zone and as a full name inside it is `Error::Protocol` when either
  reading is the requested name: the form the API uses is not documented, and the client does not
  guess. A listed record of another zone is `Error::Protocol`. Two zones of the project with one
  name are `Error::Config` for every operation on the name (section 3.8): no setting selects one of
  them, so only one zone of the project may carry the name. A record with GSLB links answers from
  its links, not from its values: it is not an rrset (section 3.4), a listing skips it, and every
  record-level operation and TXT value operation at its name and type is `Error::Rejected` after the
  read. The read again before every write (section 3.5) is the layers' `reread_before_write`. In the
  record layer the refusal of a read-only record, which needs the read, and that of a wildcard NS
  record are made before that second read (`WholeSet::check_write`); in the TXT value operations a
  read-only record is refused at the write, after it.
- `hetzner`. Only zones in primary mode are usable; a secondary zone is reported by `check` as not
  found with a detail, and operations on it are `Error::Rejected`. The client looks a zone up by its
  name (`GET /zones/{id_or_name}`), which is taken to mean that a project holds one zone of a name,
  so decision 85 has no case here; no source states it. So that the cache does not rest on that
  reading, `list_zones` caches the identifier of a name only when it lists the name under one
  identifier, and otherwise drops one cached before, as it does for a name its listing no longer
  holds (a zone deleted or turned secondary): an operation then looks the zone up by name. Values
  are removed using exactly the text the API returned. An rrset with `ttl: null` ("If not set, the
  Zone's Default TTL is used") reads as the provider's default (`Requestable`). A new rrset with the
  default is created without `ttl`, a TXT value is added with `add_records` without `ttl`, and an
  explicit TTL is turned back into the default with `change_ttl` and `ttl: null`: the OpenAPI schema
  requires the key and allows `null` with that description; no live run has confirmed it yet
  (section 13.4, item 25). `get_soa` reads the SOA rrset (`@`, type `SOA`) with the request of
  `get_rrset` and reports every field of its record and its TTL; `update_soa` is not offered (the
  documentation says who creates the SOA and that "Hetzner automatically increases the `SOA` record
  serial number", not that a change of other fields is taken), and `soa_serial` is `Provider`.
  `get_soa` follows the note under table 3.6 of the design of 0.5.0: offered where the SOA is a
  listed record without a documented write (decision 147). The apex NS set is not written.
- `nicru`. Changes are staged and published by a commit that covers the whole zone, including edits
  staged by anyone else; a rollback (`POST …/rollback`) discards every staged change. The client
  therefore (a) takes a per-zone lock in `Context` for the whole read, edit and commit; (b) refuses
  to work in a zone that has staged changes it did not make (`Error::Rejected`, nothing committed);
  (c) marks the zone in `Context` before every request that can change its staged state: before a
  TXT edit as pending commit, before each edit of a record-level operation as pending rollback
  (pending commit once every edit is staged), and before a commit or a rollback as what it attempts;
  (d) tries the commit, or the rollback, up to three times and returns `Error::Transient` if all
  fail. A mark starts unconfirmed. After an edit fails with an unknown outcome, or a record-level
  operation fails, the zone is listed again under the zone lock: without staged changes the mark is
  cleared, with them the client commits (a single edit) or rolls back (a record-level operation,
  which is never published half-applied); an edit that was certainly refused only clears the mark.
  After the last failed commit or rollback attempt the zone is listed once more: a clean zone (an
  attempt applied with its answer lost) loses the mark, and staged changes confirm it. Only a
  confirmed mark is acted on by a later operation, read or write, which commits or rolls back as the
  mark says before it goes on. A zone with staged changes and an unconfirmed mark (an operation
  dropped while a request was in flight, or a settling listing that failed) is refused by every
  operation (`Error::Rejected`; `check` reports it with its own detail) until the staged changes are
  committed or rolled back by hand; a zone found without staged changes loses its mark, confirmed or
  not. A confirmation establishes that the staged changes include this process's; it does not
  exclude a writer outside the process that staged changes in the meantime or after the zone lock is
  released, and the next operation then commits or rolls back that writer's changes too. A commit
  the provider answers with a client-error status and a `fail` document that carries an error code
  is a refusal of what is staged, and final: observed on 2026-12-06 for an NS record whose target is
  a name inside the zone without an address record there (`409`, code 4019), which is accepted when
  staged and then refused at every commit, so that left staged it stops every later change of the
  zone by any writer. The class is the status and the shape of the answer, not the one code seen; a
  `fail` under status 200 is not in it. Such a commit is not repeated. When every attempt of the
  commit was refused or never sent, the staged changes are the ones the mark stands for and the
  client rolls them back: on success the operation returns the provider's refusal (`Error::Rejected`
  with status and code, `maybe_applied` false, since nothing was published and nothing stays
  staged); when the rollback fails too, `Error::Transient` naming both failures, with the zone
  marked pending rollback so that the next operation sends the rollback again and never the commit.
  The same applies to changes an earlier operation left under a confirmed mark: the next operation,
  read or write, rolls them back and returns the refusal instead of going on, because the earlier
  caller was told its change might still be published. When an earlier attempt to commit ended
  without a known outcome, it may have published the client's changes, and what is refused now may
  be another writer's: the client rolls nothing back (hard rule 2), returns `Error::Rejected` saying
  so, and leaves the mark unconfirmed, so the zone is refused until a person settles it. That
  uncertainty travels with the mark: a mark confirmed after a commit or rollback attempt of unknown
  outcome is recorded as unsure, because the attempt may have emptied the staged state and the
  listing that confirmed the mark may have shown another writer's changes. Under an unsure mark a
  commit is still sent, but nothing is ever rolled back: a refused commit is reported as above, in
  the operation that left the changes or in a later one, and a mark pending rollback makes every
  operation refuse the zone until a person settles it. The price is that a rollback whose attempts
  all end without an answer (three 5xx in a row) is not repeated by the next operation; one whose
  attempts were refused by their answers is. A request counts as certainly refused only when the
  transport says it cannot have been applied: a 3xx in answer to a write is an unknown outcome. The
  client does not check an NS target itself before staging it: the provider's rule was seen for NS
  only (with an A record at the target's name the commit succeeds, and a CNAME to a name inside the
  zone at which nothing exists is committed), what else satisfies it is unknown, and the refusal at
  the commit with the rollback is exact. A name inside the zone in a record's value is listed
  relative to the zone, without the trailing dot, staged and committed alike, whatever form it was
  sent in (observed on 2026-12-06 for NS, CNAME and MX; names outside the zone are listed absolute).
  The client writes every name absolute and reads a name without the trailing dot as the absolute
  name below the zone, for NS, CNAME and MX and by the same rule for SRV, PTR, DNAME and SOA, so
  that what is read equals what was written and what the inspector sees; `@` inside a value was not
  observed and stays non-canonical data. A commit and a rollback of a zone without staged changes
  answer `success` (observed). The record listing shows the staged state (observed on 2026-12-06;
  Docs 4.5.2 speaks only of "resource records which are already created in the zone file"). The
  client does not yet compare the staged state with what it staged and keeps no fingerprint of it
  (section 13.4, item 22). The mark is process memory (decision 136): after a restart, or in another
  `Context`, a zone left with staged changes is refused like a foreign writer's
  (`Error::rejection()` is `Rejection::ForeignStagedChanges`; under an unconfirmed or unsure mark of
  this context, `Rejection::OwnStagedChangesUnknown`). Two calls, offered where the capability
  `staged_changes` is true (nic.ru only), let an application that keeps a journal of its intent
  recover without a person: `staged_state` lists the zones once and reports `has-changes` and this
  context's mark, sending nothing else and taking no lock; `settle_staged` takes the zone lock,
  looks the zone up, and rolls back (`Resolution::Rollback`), commits (`Resolution::Commit`, which
  publishes whatever is staged, another writer's edits included, as hard rule 2 allows when the
  capability says so) or commits only when the staged zone differs from the published one by exactly
  the rrset changes the application names (`Resolution::CommitIf`; otherwise
  `Rejection::StagedChangesNotAsExpected` and nothing sent but reads). The staged zone is the record
  listing (observed). The published zone is the latest version (`GET …/revisions`, Docs 4.3.2, and
  `GET …/revisions/<n>`, the zone file of Docs 4.3.3): the documentation calls the commit "fixing
  zone version and zone upload to DNS servers", which makes the latest version the published zone,
  and a probe of 2026-12-08 observed it: staging and a rollback added no version and the latest did
  not hold the staged record, a commit added the next number, which held it (a number above the
  latest is `409`, code 4037). The current zone file of Docs 4.1.1, "the current version" in the
  documentation, held the staged record: it is the staged state, and the client does not read it.
  `live_nicru_recovery` passed the same day. The comparison is by owner name and type, records as
  canonical data, the TTL in effect, SOA left out; anything the client cannot read in either view
  refuses. A comparison and the commit after it are two requests apart: an edit another writer
  stages in between is published too. `settle_staged` sets no mark: dropped part-way it leaves the
  zone as a stop leaves it, and a repeat reads the zone afresh; its commit and rollback are tried
  three times, and one whose answers are lost is settled by a zone listing (a clean zone is reported
  as settled). `check` and `list_zones` exchange a token and list the zones; they touch neither
  staged state nor marks, and the token cache leaves nothing behind when its fetch is dropped, so
  they are cancel-safe at nic.ru too (`check_and_list_zones_cancel_safe`, true for every provider).
  Reads (`get_rrset`, `list_rrsets`) take the zone lock too and refuse a zone with staged changes
  that are not under a confirmed mark of this process (`Error::Rejected`). A record without `<ttl>`
  takes the zone's default (Docs 4.6) and reads as the provider's default (`Requestable`): a record
  staged without `<ttl>` gets it, and a switch to it from a number, like any TTL change, stages the
  value again (without `<ttl>`) and deletes the old record. A TXT record staged again so is sent
  with exactly the `string` elements the listing showed for it, in either reading of TXT data, so
  another writer's record of several strings, or of one string over 255 octets, keeps its form
  (section 3.5); one whose elements cannot be sent unchanged keeps its TTL (`Error::InvalidInput`;
  nothing is published, the edits staged for other records of the set before the refusal being
  rolled back). A zone under a Secondary service is not usable (`Error::Rejected`). A zone listed
  under more than one DNS-master service of the contract is `Error::Config` (section 3.8): the
  client cannot tell which service holds its records and has no setting that selects one. Under a
  `StopSignal` (section 3.9) the client's settling sections are: a TXT edit from its mark to the end
  of its commit, or of the settling of an edit of unknown outcome; the mark and the edit of each
  record-level edit; the commit of a complete record-level change or the rollback of an incomplete
  one; the commit or rollback of what an earlier operation left (after a safe point); and the
  attempts and the listing of `settle_staged` (after a safe point). A stop is observed before a TXT
  edit's mark, between two edits of a record-level operation (which then rolls its edits back), at
  the zone lock and at every listing outside a section. A record-level call whose edits were all
  discarded by a rollback answered with success, with no commit, edit of unknown outcome or leftover
  settled before, says `maybe_applied: false` for every error, a stop included (decision 137; in
  0.4.0 only a refused commit that was rolled back said so), when a record listing after the
  rollback shows the published zone as the call's listing found it before its first edit (compared
  by the records' identifiers, which the API never reuses and never keeps for a changed record);
  otherwise another writer committed in between and the call says `true`. A zone found without
  staged changes when the rollback was to be sent is not taken for that either, since an edit
  answered with success that is no longer staged was committed or discarded by someone else. A
  `settle_staged` whose attempt ended without a known outcome while the zone still has staged
  changes makes the context's mark of the zone unconfirmed: what is staged may be another writer's,
  and the zone is refused, never settled, under that mark. A grace period that ends the commit or
  rollback of an earlier operation's leftovers before any attempt was sent puts that operation's
  mark back as it was. With a grace period, the attempts of a commit or a rollback end once it has
  passed (their error says so instead of "after three attempts"), the listing that settles their
  outcome is not sent, and the call returns `Error::Stopped` with `unsettled` true when a mark it
  set is still in the context; the next operation in the zone in this process refuses it
  (`Rejection::OwnStagedChangesUnknown`), and `settle_staged` resolves it in any process. Bounds:
  section 3.7. TXT records in the kept reading (design section 4.4), with limits: each string of a
  record is one `string` element; the API lists the elements as sent, and the name servers were seen
  to serve them as listed for short records and cut otherwise for records of 258 octets of text or
  more. Every observation (2026-12-07 to 2026-12-09: `part one`, `part two` served as listed; one
  element of 300, 510 and 1000 octets in cuts of 255; 255 and ` second` as 255, an empty string and
  ` second`; 255, 255 and `x` as 255, an empty string, 252, `aaa` and `x`; 254 and `x` as 254, a
  space and `x`; `x` and 255 as `x`, 251 and 4) is what comes out when the elements are joined into
  one text with `" "` between two of them and the text is cut into quoted pieces of 255 octets. A
  kept write sends only the forms seen served as listed (decision 149 (8)): one string whose text (a
  quote or backslash counted twice) is at most 254 octets, and two strings whose text (three octets
  between them) is at most 19 octets, `part one`, `part two` being the longest seen; a kept read
  preserves the listed elements in non-canonical data for every other record, except one element
  over 255 octets of ASCII without a quote or backslash, read as its cuts of 255; a kept write also
  refuses an empty string (code 4305) and a string that ends with a space or holds two spaces in a
  row (rewritten by the API). Two strings of 20 to 254 octets of text and three strings or more were
  not observed and are refused (section 13.4, item 45). The operation keeps the reading of its read,
  in which its writes encode TXT records. `get_soa` reads the SOA record of the zone's listing
  (`GET …/zones/{zone}/records`, documentation 4.5.1 and the example of 4.5.2; the `<soa>` element
  of 4.6.1) with the request the record layer sends, and reports every field and its TTL (the
  provider's default where the record has none), since reading needs no apex write (decision 147).
  `update_soa` is not offered: the `<soa>` element is documented as a request form only and no write
  of it is; who moves the serial is not documented (`Unknown`). The apex NS set is not written (the
  commit checks NS targets, observed on 2026-12-06).
- `regru`. `check` calls the API's no-operation request, which the documentation describes as
  requiring valid credentials, on every call; `credentials_verified` is always true. No function
  sets a TTL and the listing states none: every set reads with the provider's default, which a write
  may request (`Requestable`). The owner name of a listed record is compared after trimming white
  space around `subname`, at the record level and for the TXT value operations alike; a removal
  always sends the client's own relative name. A plan that would remove a record whose listed
  content is empty or blank is refused with `Error::Rejected` before any write, since
  `zone/remove_record` without a content removes every record of the type at the name (documentation
  9.18).

  Observed against the live API on 2026-12-06 (the live tests and a probe of plain calls; section
  13.4, items 21, 24, 30 and 43, has the answers):
  - TXT. The API does not enforce the documented alphanumeric-only alphabet: it stored and served
    texts with `-`, `_`, spaces, `=`, `:`, `~` and `;` and a text of 300 characters, and refused
    non-ASCII letters. A `"` inside a text is stored, listed and served as written. A `\` is stored
    and listed as written and dropped by the name servers (`back\slash` was served as `backslash`).
    Quotes around a text are stripped when it is stored (`"quoted"` became `quoted`); a quote at one
    end only was not tried. The client sends printable ASCII without `\` and with neither a `"` nor
    a space at either end, and refuses the rest (the TXT value operations before any request,
    `set_rrset` after its read and before any write); `txt_plain_only` is false. A listed text with
    a `\` is not read as a value, since the name servers serve another text: it is non-canonical
    data at the record level and a foreign value to the TXT value operations.
  - An add the API does not store. `zone/add_txt` answers `success` and stores nothing for a text
    the name holds and for one that differs from a held text only in the case of letters. So every
    add, of every type, is followed by a read of the zone, as every removal is, and an operation
    reports a change only when the read shows it. A TXT value whose case twin is at the name is
    `Error::Rejected` (from `set_rrset` before any write; from `add_txt_value` after the add, which
    changed nothing); another add that is not listed afterwards is `Error::Protocol`.
  - CNAME, MX, NS, SRV and CAA are read and written in the forms observed: a name inside a value
    absolute with its dot; the MX preference, the SRV priority and the NS record number in the
    listing's `prio`; the SRV content `<weight> <port> <target>`; the CAA content
    `<flags> <tag> "<value>"`. `zone/add_srv` takes the whole owner name below the zone as
    `service`. A new NS record gets the smallest record number from 1 up that no NS record of the
    name is listed with.
  - HTTPS is read and not written (`read_only_types`). One record was observed: `zone/add_https`
    with `subdomain`, `priority` 1, `target` `.` and `value` `alpn=h2` is listed with the `content`
    `. "alpn=h2"` and `prio` 1, and was removed only by the content `. alpn=h2` with `priority` 1.
    The client reads content of the form `<target> "<value>"` as `<prio> <target> <value>` where
    that parses, and anything else as non-canonical data. Writing would rest on one observed
    parameter, a removal on a rule seen once, and what the name servers serve was not observed.
    `zone/add_svcb` is refused (`INVALID_ZONE_RECORD_TYPE`).
  - Removal. The content is matched exactly: a text that is the beginning of a longer one does not
    match the longer one. An MX, an NS and an SRV record are found only when `priority` carries the
    listed `prio`, so the handle of such a record is its content and its `prio`, and a record of
    those types listed without a readable `prio` is refused before any write. A removal that matches
    nothing is answered `RR_NOT_FOUND`; the read after the removal decides whether the record is
    gone, whatever the answer was. The same read looks for the other records of the name and type
    listed before the removal; a missing one is `Error::Protocol` with `maybe_applied` (the match
    was observed for the prefix case alone; another writer removing its own record at that moment
    causes the same error). A content of nothing but white space and double quotes counts as blank
    and is refused before the removal is sent.
  - Errors come with status 200, those about a function's parameters in the entry of the domain.
    `INVALID_DOMAIN_NAME_FORMAT` (a malformed name, or a zone under a top-level domain the registrar
    does not serve) is "zone not found", as `DOMAIN_NOT_FOUND` is (item 24).
  - Rate limit. The documentation states 1200 requests an hour for a client and for an IP address.
    After 12 requests within about 25 seconds, 1 s apart within each of four processes, every
    request was answered `IP_EXCEEDED_ALLOWED_CONNECTION_RATE` (status 200, no header that states a
    wait) for at least 14 minutes, during which one request a minute was sent; after about an hour
    without requests a call succeeded; 26 requests 3 s apart and later about 45 requests 3.2 s apart
    met no refusal. So there is a limit over a short window that the documentation does not state,
    and requests during a refusal appear to prolong it. `min_request_interval_ms` defaults to 3000,
    the documented average; the refusal is `Error::RateLimited` without a wait and the client never
    repeats the request. `Error::RateLimited` carries the code
    (`IP_EXCEEDED_ALLOWED_CONNECTION_RATE` or `ACCOUNT_EXCEEDED_ALLOWED_CONNECTION_RATE`) as
    `Error::provider_code`.
  - TTL and propagation. The name servers served every record with a TTL of 86400. A written set was
    served by all 16 addresses behind the two name-server names after 135 to 262 s and a removed one
    was gone after 251 to 297 s; `default_propagation_timeout` is 600 s. SOA. The API has no SOA
    record: `zone/get_resource_records` answers the zone's `soa` object (`ttl`, `minimum_ttl`,
    spelled `1d`, `3h`) and `zone/update_soa` changes those two (the documentation as the Perl SDK
    Regru-API 0.044 mirrors it; observed on 2026-12-08: `ttl` `1h` made the name servers serve every
    record of the zone, and the SOA, with 3600). `get_soa` reports them as the SOA's TTL and
    MINIMUM, every other field `None`. `update_soa` changes MINIMUM only, in whole hours or days
    (the forms seen), and always sends both times, the TTL unchanged as read, since whether one may
    be sent alone is not documented; the request carries no condition, so a time another writer
    changes between the read and the write goes back to the value read. The TTL is not offered
    (`Error::Unsupported`, part `SoaField(Ttl)`): it is the TTL of the whole zone, so a change of it
    would change the TTL every record is served with, more than a call that names a field of the SOA
    should (decision 147). `live_regru_apex` changes MINIMUM in the zone of the live runs and sets
    it back, also on failure (allowed by the maintainer for this zone, the one exception to apex
    writes in a throwaway zone only; decision 147). Observed on 2026-12-09 (a probe of plain calls
    and `live_regru_apex`, which passed): `zone/update_soa` answers the domain's entry inside a
    top-level `success`; `minimum_ttl` without `ttl` is refused there (`NO_PARAM`, `error_params`
    `{"ttl": null}`), so the TTL resent as read is required; with it resent, nothing else changed
    (the whole listing equal, the SOA and NS served with TTL 86400). MINIMUM `1h`, `2h` and `3h`
    were applied and the listing showed them at once; the name servers served them 20 to 280 s
    later, with a serial the provider moved (`soa_serial` `Provider`). `4h` was answered `success`
    and not applied (the listing read at once and the name servers for 10 minutes kept `3h`): the
    layer's read after the write returns `Error::Rejected` with `maybe_applied` true naming MINIMUM,
    the error for a provider that answered success and kept another value, and nothing is retried.
    The client does not restrict MINIMUM to the values seen applied: which values the API takes is
    not established, and the read after the write catches a dropped one. The live test does not ask
    the name servers, which serve a change minutes after it (section 13.4, item 54).

- `beget`. `check` calls the domain listing, which like every method of the API requires the login
  and password; `credentials_verified` is true also with an empty zone list.
- `rfc2136`. DNS over TCP to the configured `server` (an IP literal or a host name, with an optional
  port, default 53).
  - Timeouts: `ContextOptions::connect_timeout` covers name resolution and the TCP connect. The
    addresses a host name resolves to are tried in order, each within the time left divided by the
    addresses not yet tried, so the last one gets all that remains and no attempt runs past the
    timeout (decided by the maintainer on 2026-11-24, decision 86 of section 13.3; before, an
    attempt had no bound of its own, and a first address that dropped the connection attempt
    silently used up the whole timeout). An attempt ended by its share makes the failure "timed
    out"; refusals alone are "could not connect"; both are `Transient`. `connect_timeout` has no
    upper bound, so the deadline is computed with a checked addition: a timeout that ends later than
    the clock can say, `Duration::MAX` for example, is no deadline, and the shares are then as good
    as unbounded. `ContextOptions::request_timeout` covers one exchange, from sending a message to
    having read the whole response. A response is at most 65535 octets by the framing. Queries and
    the single-RR add and delete of the TXT value operations are idempotent on the server (RFC 2136
    section 3.4.2) and get at most 3 attempts with the back-off of section 5.3; `SERVFAIL` counts as
    a transient failure. Record-level updates, which carry value-dependent prerequisites, are sent
    once.
  - Listing. `list_rrsets` makes one zone transfer (AXFR, RFC 5936) over TCP, signed with the
    client's key. Every message is verified (RFC 8945 section 5.3.1): the first and the last must be
    signed, at most 99 in a row may be unsigned, each signed one over the prior MAC with its length,
    the unsigned messages since and its timers, as BIND 9, Knot DNS and PowerDNS compute it (their
    source read on 2026-11-16); `dig` 9.10.6 verified the mock's transfers on 2026-11-16, and a
    transfer from a real name server is still to be checked. Records of unsigned messages are taken
    only after the next signed message verifies; a failure is `Protocol`, is not repeated, and
    returns nothing. A signed REFUSED is `Forbidden`, a signed NOTAUTH `ZoneNotFound`; a server that
    answers a denied transfer unsigned (Knot DNS, by its source: NOTAUTH without TSIG) gives
    `Protocol`, since an unsigned error is not believed. The transfer begins and ends with the same
    SOA; another serial in a signed closing message is `Transient`, as are a cut connection,
    SERVFAIL, a read timeout and the deadline, repeated as a query is. Section 3.7 sets no overall
    deadline because every part of an operation is bounded; a transfer has up to 100 000 parts, so
    one attempt is bounded at 20 times `request_timeout`. Each attempt is also bounded in size: on
    the wire by the setting `max_transfer_mib` (1 to 1024 MiB, default 64; every octet read from the
    connection counts, length prefixes included), at 100 000 messages, and at four times the setting
    for the records held once decoded (256 MiB by default); reaching one is `Protocol` naming it. On
    a target with 32-bit pointers the setting 1024 is refused as `Config`: four times it, 4 GiB,
    does not fit the address space, so the bound on the records held could never be reached. The
    size limit is a setting since 2026-11-24 (decided by the maintainer, decision 87 of section
    13.3); before, 64 MiB was a constant. It is in MiB because a finer unit says nothing about a
    zone, and the other bounds stay constants: the message count bounds work per message, which does
    not grow with the zone an application expects, and the time bounds follow `request_timeout`.
    Values are read as `get_rrset` reads them, so a listed set the record-level operations can
    address is `Unchanged` when written back; glue and occluded sets are listed but answer
    `Rejected`, the SOA is listed and changed only by `update_soa`, and the apex NS set is written
    under `Expect::Matches` only (below). DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM and query or meta
    types are skipped as `NotPlainRecords`; CDS, CDNSKEY, ZONEMD and private types are listed.
  - `ContextOptions::loopback_only`: a `server` that is not a loopback IP literal is `Error::Config`
    at construction. Host names are refused in that mode, since classifying one would need a lookup.
  - A response whose TSIG does not verify against the request is `Error::Protocol` whatever its
    response code, so a forged negative answer cannot turn a removal into `NotPresent`. TSIG errors
    are `Error::Auth`, with a hint about clock skew for `BADTIME`: `BADKEY` and `BADSIG` unverified,
    since RFC 8945 requires those answers to be unsigned (a forged one can therefore make an applied
    update look refused, which is why the error of an update answered this way says that the update
    may have been applied, section 5.3), every other TSIG error only when its MAC verifies.
    `NOTAUTH` is `ZoneNotFound`; `REFUSED` on an update is `Forbidden`; `REFUSED` on the query
    before a TXT value operation is tolerated and leads to the blind path of section 3.5, while at
    record level it is `Forbidden`, since `SetOutcome` has no blind outcome. The TSIG key is at
    least 16 octets.
  - Preconditions: the protocol's update prerequisites (RFC 2136 section 2.4) are evaluated by the
    server atomically with the update, hence `Preconditions::Atomic`. The record-level operations
    send `Expect::Absent` as "RRset does not exist" and `Expect::Matches`, as well as the client's
    own read, as "RRset exists (value dependent)"; a failed prerequisite (`YXRRSET`, `NXRRSET`) is
    `Conflict`, and the layer repeats the operation once from a new read, which ends in
    `PreconditionFailed` when the expectation no longer holds (section 3.4). A CNAME write also
    carries "name is not in use"; its `YXDOMAIN` answer is `Rejected`. A write of any other type
    (RRSIG and NSEC excepted) also carries "no CNAME RRset" (section 2.4.3), the replacement of an
    existing rrset included: a server applies the deletion of the old rrset and ignores the adds
    next to a CNAME (section 3.4.2.2), and the read does not show such a CNAME reliably, since a
    server answers a query whose type it holds with that rrset alone. In a replacement only this
    prerequisite can fail with `YXRRSET`, and that answer is `Rejected`. A CNAME replaced beside
    other data has no prerequisite that says so. An update longer than 65535 octets is
    `InvalidInput`. A prerequisite cannot express a TTL, so a TTL in `Matches` is compared by the
    client after its read.
  - The TXT value operations send single-RR changes (`PerValue`); deleting a whole rrset is never
    sent by them. An add carries one prerequisite, "no CNAME at the name" (RFC 2136 section 2.4.3):
    without it a server silently ignores a TXT add at a name that owns a CNAME (section 3.4.2.2),
    and the client would report a value as created that was not. The server's `YXRRSET` answer is
    `Error::Rejected`.
  - TTL: with read access an add carries the TTL of the existing rrset. Without it the exception of
    section 3.6 applies: the add carries the client's `ttl`, and the server may apply it to the
    whole rrset. A requested TTL may be anything the protocol carries, 0 to 2^31 − 1 (RFC 2181
    section 8), a delegation's 172800 included; the `ttl` setting keeps 1 to 86400. The blind
    removal sends the value in 255-octet strings and cannot match a record of other cuts, which the
    server keeps; it reports `Accepted` all the same.
  - TXT in the kept reading (section 4.4, `Kept`): RDATA carries the character-strings, so a kept
    read takes each RR's strings as received (in a query and in a zone transfer alike), RDATA that
    is not a list of strings as non-canonical data in the generic form, and a kept write sends each
    member string by string; no form is refused, since the protocol carries every one. Offered from
    the protocol (decision 147) and observed on 2026-12-09 at BIND 9.20.30, Knot DNS 3.4.6 and
    PowerDNS 4.9.20 (`tests/rfc2136_servers.rs`, `kept_txt`; section 13.4, item 46): each stores,
    answers to a query and transfers strings cut anywhere, 255-octet strings, 40 strings in one
    record, an empty string before another, a lone empty string, several empty strings, binary
    octets, quotes and backslashes as written (`kept_txt_forms`), a change of the cuts alone is a
    replacement, and `remove_txt_value` of a record's joined value deletes that record whatever its
    cuts. A write in the joined reading (a TTL change, `add_txt_value`, `remove_txt_value`) keeps
    another writer's strings, since a record that stays is sent with its RDATA as read
    (`joined_writes_keep_cuts`). RDATA of 64000 octets (250 strings of 255) is stored and served by
    all three; its conditional replacement cannot fit one message and is refused before any request,
    and PowerDNS cannot transfer a zone that holds it ("attempt to write an oversized chunk", the
    connection closed), so `list_rrsets` of such a zone fails there with `Transient`.
  - SOA (sections 3.6 and 3.7, from RFC 2136): `get_soa` is a signed query of the zone's SOA, which
    must be answered with AA and exactly one SOA RR owned by the zone's name (none is `Protocol`);
    `update_soa` of every field of the RR is one UPDATE with the prerequisite "RRset exists (value
    dependent)" on the SOA RR as read and the add of the new SOA RR, which a server takes when its
    serial is greater (section 3.4.2.2): the serial named, or the one read plus one. A change since
    the read fails the prerequisite (`Conflict`, one repeat from a new read). The read after the
    write compares the named fields only. Observed on 2026-12-09 at BIND 9.20.30, Knot DNS 3.4.6 and
    PowerDNS 4.9.20: an SOA with a lower or equal serial is ignored with NOERROR, a greater one
    replaces the SOA and keeps the serial it carries, and every field of the RR is taken. BIND and
    Knot DNS also take the TTL of the added RR; PowerDNS keeps the SOA's TTL, and no UPDATE changes
    it there (the deletion of the SOA rrset is ignored), so `SoaField::Ttl` is not in `soa_fields`.
    Every update that changes other records advances the serial (BIND and Knot DNS by one, PowerDNS
    to the date form `YYYYMMDDnn` of its default `SOA-EDIT-DNSUPDATE`); each is a server setting,
    and the client talks to any server, so `soa_serial` stays `Unknown`. PowerDNS answers NXRRSET to
    a value prerequisite naming the SOA it serves once an UPDATE replaced that SOA, until another
    change advances the serial (it stores the replaced SOA in a text form its prerequisite check
    does not match; RFC 2136 section 3.2.3 has the prerequisite hold). With the zone metadata
    `SOA-EDIT` it serves an SOA whose serial differs from the stored one while the stored serial is
    below what `SOA-EDIT` computes, and checks the prerequisite against the stored SOA, so it
    answers NXRRSET until the two agree (`tests/rfc2136_servers.rs`, `pdns_soa_edit`). On NXRRSET
    the client reads the SOA again: when it differs, another writer changed it, and the answer
    stands as `Conflict`; when its RDATA and TTL are those read before, the answer is `Conflict` as
    well, with a hint that names these causes, and nothing is written. The update is never sent
    without the prerequisite (decision 149 (2)): such a resend is conditional on the serial alone
    (section 3.4.2.2), and at a server that serves another SOA than it stores it overwrote an SOA
    another writer stored through UPDATE in the round trip before it (observed at PowerDNS 4.9.20
    with `SOA-EDIT` on 2026-12-09), as it would overwrite an SOA a writer outside UPDATE stores with
    the same or a lower serial at any server. At PowerDNS with its default settings `update_soa`
    therefore succeeds once after each change of another record, and a second one in a row is
    `Conflict`; the capability is the client's, not the server's, and the client does not probe the
    server for it. The mock fails the prerequisite the way PowerDNS does by default
    (`Control::lenient_soa_prerequisite` turns that off) and advances the serial by one on every
    other change.
  - The NS rrset at the apex (`ApexNs::Writable`, under `Expect::Matches` only): a server ignores
    the deletion of the apex NS RRset (section 3.4.2.3) and of its last NS RR (3.4.2.4), so the
    replacement is one UPDATE with "RRset exists (value dependent)" on every RR read, the adds of
    every member, then "delete an RR from an RRset" for each RR read that is not a member. With the
    adds first, the apex never holds no NS RR. Observed on 2026-12-09 at all three servers: the
    replacement and its way back succeed; a delete of the last apex NS RR, of the apex NS rrset, of
    the SOA rrset or RR, and a class-ANY delete at the apex (which removes the other rrsets there)
    leave SOA and NS, each answered NOERROR, as sections 3.4.2.3 and 3.4.2.4 say. A replacement by a
    disjoint set succeeds, and an NS RR another writer adds after the read makes the write
    `PreconditionFailed` with nothing written. Knot DNS answers NOERROR to the add of an NS RR the
    apex holds with another TTL and keeps the TTL (BIND and PowerDNS take it); a TTL-only change was
    reported `Replaced` there with nothing changed. A write that gives the apex NS rrset another TTL
    than the one read while one of its records stays is therefore `InvalidInput` after the read and
    before any request; a set of other records takes the new TTL.
  - DS (decision 146): a server answers DS at the name of a delegation from the parent side, with AA
    (RFC 4035 section 3.1.4.1), so a DS rrset there is read and written as any other set; below the
    delegation the referral refuses it, and at the apex the record layer does. The mock answers DS
    at a delegation the same way, as the DNS mock does. Observed on 2026-12-09: all three servers
    store a DS rrset at a delegation, answer it with AA, transfer it and delete it. A DS at the
    apex, sent by `nsupdate`, is ignored by BIND with NOERROR (its log: "attempt to add a DS record
    at zone apex ignored") and stored by Knot DNS and PowerDNS; the client refuses it before any
    request.
  - The local-server scenarios `kept_txt`, `soa_and_apex_ns` (the shared apex steps of
    `tests/common/apex.rs` and the serial around a record change), `ds_at_a_delegation` and
    `server_observations` (updates the client never sends, sent by `nsupdate`) ran against BIND,
    Knot DNS and PowerDNS on 2026-12-09 (section 13.4, item 46). PowerDNS runs there with
    `security-poll-suffix=` empty, so that it sends no query off the machine when it starts.
- `route53`. The zone is found by exact name among public hosted zones; several with the same name
  are `Error::Config` unless `hosted_zone_id` selects one. Region `us-east-1` and service `route53`
  are constants. A signature rejected for clock skew is `Error::Auth` with that hint. A requested
  TTL may be 0 to 2147483647, as the API accepts (`ResourceRecordSet.TTL`); the `ttl` setting keeps
  1 to 86400. The read before a TXT value operation asks for two rrsets at the name and type, as the
  record-level read does: a second set of the same name and type makes the name not plain records,
  and the operation is `Error::Rejected` with nothing written, whatever the first set carries. The
  API reference does not state that a set without `SetIdentifier` never shares its name and type
  with another set, so the client does not rely on it. SOA and the apex NS (section 3.6, from the
  documentation; not yet run against the live API): the SOA is a record set, read by `get_soa`
  (every field and the TTL); Route 53 never moves the serial itself (`soa_serial` `Application`).
  `update_soa` and writes of the apex NS rrset are not offered (`ApexNs::NotWritable`; section 13.4,
  item 48). The Developer Guide describes changing both in the console only ("Except in rare
  circumstances, we recommend that you don't add, change, or delete name servers in this record";
  the SOA's TTL and minimum "one option is to change"), names no API action for it, and says "You
  can't delete the records that have a value of NS or SOA for Type" ("Deleting records"), which
  speaks against the conditional batch of a `DELETE` as read and a `CREATE` that every other rrset
  is written with. The provider's Terraform resource (`aws_route53_record` with `allow_overwrite`)
  changes both with an `UPSERT`, which is not conditional: `Expect::Matches` of the apex NS rrset
  and the read an SOA update rests on would hold only within the process, which the provider's
  `Preconditions::Atomic` does not say. The mock still accepts the conditional batch for both (an
  invented rule) and refuses one that leaves the apex without exactly one SOA and one NS rrset
  (invented); no client request depends on either. DS is read and written as the canonical DS text
  (decision 146), the documented field order.
- `selectel_v2`. Names are sent in Unicode form. Records with the `disabled` flag follow section
  3.4. An rrset holds at most 100 records; a larger request is `InvalidInput`. An rrset is addressed
  by reading it by name and type on every operation, not by a remembered ID. The answer to a create
  of an existing rrset is not documented; the live API answers `409` `this_rrset_is_already_exists`
  (observed on 2026-12-06). The client does not rest on the status: a refused create is followed by
  a read (section 3.5); the delete of the rrset is sent once. Error bodies are
  `{"error": <code>, "description": <text>}` and become the error's text as `<code>: <text>`. As
  observed on 2026-12-06: `422` `bad_request` for content in the wrong format and for two equal
  contents in one write, and `400` `bad_request` for a type the API does not have, are `Rejected`;
  `404` `rrset_not_found` to an update or a delete means the rrset changed after the read
  (`Conflict`, or for a delete a new read that decides); `404` `zone_not_found` to a listing is
  `ZoneNotFound` and drops the cached zone ID; `401` comes from the front server with an HTML page,
  makes the transport discard the cached token; a read is then sent once more with a new token,
  while a write, which is sent once, ends with `Error::Transient`, and the repeat of the operation
  obtains a new token; for a token just obtained is `Auth` with the page's title as its text. The
  record layer never asks for one value twice, so the client does not send equal contents. The API
  compares the text of contents, not their value: it accepted one rrset with the records `"ab"` and
  `"a" "b"`. Such an rrset reads as the value once; a write that keeps the value writes both records
  back, and a removal or replacement takes both. The client writes TTLs from 5 to 604800, below the
  documented minimum of 60: the API refuses 604801 (`400`), refuses 0 and 1 with "Input should be
  greater than or equal to 5" and a create without `ttl` with "Field required", and accepts, stores
  and serves 5, 6, 30, 58 and 59 (observed on 2026-12-06 to 2026-12-08). The order of an rrset's
  records is not kept (a create's answer, the listing and the name servers each state another),
  names inside values keep the case they were sent in, and AAAA and SSHFP content is stated in lower
  case; the client compares sets of canonical data, in which these differences vanish. An ALIAS
  rrset is served as the addresses of its target (observed on 2026-12-07). An update sends back the
  comment and, in the documented `X-Managed-By` header, the managing resource as read. Observed on
  2026-12-08 (a probe of plain requests): an update without `comment` keeps the comment, one with a
  new comment replaces it; an update with an `X-Managed-By` UUID does not set `managed_by` (it stays
  `null`), so a managed rrset cannot be made through the API and its handling is tested against the
  mock only; a delete with an `X-Managed-By` that is not a UUID is refused with `400`
  (`"location": "header.X-Managed-By"`), and a delete with a JSON body is accepted. A record created
  with `disabled: true` is not served (all records disabled: NXDOMAIN); the full listing states it
  with `disabled: true`, but the answer to the create, a listing filtered by name and type and a
  read by ID state only the enabled records of a set that holds both, for as long as it was watched
  (126 s). The client therefore reads an rrset from the zone's listing without filters, so that a
  write keeps another writer's disabled records. A zone created and deleted through the API answers
  `404` to a read, a listing and a create by its old ID (`zone_not_found`), which the client maps to
  `Error::ZoneNotFound` after dropping the cached ID. 8000 reads in 695 s and 2000 updates in 291 s
  met no rate refusal (2026-12-08). An rrset that a web resource manages (`managed_by` read) is
  deleted like any other, by `delete_rrset` and by the removal of its last TXT value; taking a
  record over from an external tool is the application's decision (decided by the maintainer on
  2026-11-14). The delete carries the managing resource in the `X-Managed-By` header as read, which
  the OpenAPI documents for `DELETE` as for `PATCH`; the provider's own Go client sends the delete
  without it, and whether the API needs it is not documented. A refused delete is the error its
  status maps to and is not sent again in another form. A listing follows a positive `next_offset`
  until the items received reach the stated `count`, and past it while pages still bring items and
  name a next offset, since an earlier page's `count` may be stale; a listing that ends short of its
  `count` is `Error::Protocol`. The pages of one listing are separate requests, and the live API
  does not keep the order of the items between them: with a zone of 12 rrsets read in pages of 2, an
  rrset was the last item of one page and the first of the next, and another rrset of the same name
  was on no page, while every page stated `count` 12 (observed on 2026-12-06). The client asks for
  pages of 1000, the most the API gives (`limit=1001` is `400`), so a listing of up to 1000 items is
  one answer and is taken as it is. A listing of several pages (the zones, the rrsets of a zone, the
  rrsets under a name filter) is returned only when no identifier occurs twice and the number of
  items is the `count` every page stated; otherwise the whole listing is read again, three times in
  all, and then it is `Error::Protocol`, never a listing with an item missing. The check cannot see
  an item replaced by another one of the same listing in every attempt without a repeat; a repeat is
  what the API was seen to produce. Inside a value, a name without the trailing dot and `@` are read
  as non-canonical data (section 4.9): the live API refuses to store a name without the dot (`422`,
  "Not in expected format (parsed as '<the same with the dot>')", observed on 2026-12-06 for CNAME
  and MX), so none was seen in a listing, and what one written through another interface of the
  provider would mean is not known. TXT content is read by one rule at both levels (section 11.2):
  unquoted or mixed content is non-canonical at record level, and the TXT value operations never
  take it for a value of theirs, so an add puts the value next to it and a removal answers
  `NotPresent`. A project given by name is scoped within the account's Keystone domain, and the
  project ID the identity service states for the token tells the project's zones from others; of
  several zones with the requested name, the one of that project is used. When that leaves no single
  zone, the name is `Error::Config` (section 3.8): the project holds more than one zone of the name,
  which no setting resolves, or the API lists several and none is known to be the project's, which
  the settings `project_id` or `project_name` resolve by naming the project that holds the zone. A
  single zone of the name is used whatever project it states, and a write to a zone of another
  project is refused by the API (`Forbidden`). `check` exchanges the credentials for a new token
  even when one is cached. TXT records in the kept reading (section 4.4): the API lists quoted
  strings as written and the name servers serve them so (observed on 2026-12-06 and 2026-12-08), so
  a kept write sends the record's canonical text, its strings quoted and separated by one space (the
  API refuses two); a kept read takes quoted content in the provider reading with its strings, and a
  listed string over 255 octets as its cuts of 255, as it was served. The probe of 2026-12-09 saw
  `"a" "" "b"`, `"" "x"`, one string of 255 octets, `"<255>" "<255>" "x"` and `"a " "b"` taken,
  listed byte for byte and served string for string, so these forms are written; every other form
  with an empty string beside others was not tried, is not written and reads as non-canonical data
  (decision 149 (7)). `get_soa` reads the SOA record of the listing (the form seen on 2026-12-08);
  the SOA "cannot be edited", so `update_soa` is not offered, and its serial is the provider's
  ("changes when the zone is updated"). The apex NS set is not written.
- `timeweb_cloud`. Records are created, updated and deleted with the `v2` calls
  (`POST /v2/domains/{name}/dns-records`, `PATCH` and `DELETE /v2/domains/{name}/dns-records/{id}`),
  where `name` is the owner name: the domain for the apex, the full name below it. The deprecated
  `v1` create and delete are not used (section 13.4, item 12). The API has no `v2` listing; every
  read uses the `v1` calls, which are not marked deprecated. What follows rests on the live API as
  observed on 2026-12-06 (the client's `api.rs` records each answer). `GET /v1/domains/{zone}`
  states the domain's subdomains. `GET /v1/domains/{zone}/dns-records` holds the TXT records of
  every name of the zone, each with a `data.subdomain` relative to the zone and the zone in `fqdn`,
  and the SRV records of every name, each without `data.subdomain` and with the zone in `fqdn`;
  `GET /v1/domains/{name}/dns-records` holds the records of the other types at exactly that name,
  each without `data.subdomain` and with the name in `fqdn`, and is `404` for a name with nothing. A
  read therefore asks for the domain, lists the zone and lists each stated subdomain; a read of one
  name (`get_rrset`, and the read a record-level write begins with) also lists that name when it is
  neither. The reason is a kind of name the API tells nobody about: a name whose leftmost label
  begins with an underscore takes records without being a subdomain, so a CNAME at
  `_acme-challenge.www` is in no listing but its own. `list_rrsets` cannot find such a record and
  says nothing about it; TXT records are complete in every read. The crate has no way to mark a zone
  listing as possibly incomplete, so this limit is documented (rustdoc of `TimewebCloud`,
  `PROVIDERS.md`) and not reported per call. Each listed record is placed at its owner name
  (`names.rs`): the observed forms state it outright, and a `data.subdomain` beside an `fqdn` that
  is the zone is relative to the zone. For the forms the description allows and the live API was not
  seen to give, the client decides per listing whether names are relative to the zone or full; a
  name that reads both ways and that no listing settles is `Error::Protocol` on a read of it and is
  reported in `skipped` by a zone listing; an empty or `@` name without `fqdn` in the listing of a
  subdomain is `Protocol`; a relative name without `fqdn` in the listing of a subdomain is read
  relative to the zone, and evidence of the other reading is `Protocol`; a `data.subdomain` beside
  an `fqdn` other than the zone, which the description (as read on 2026-12-07) makes relative to
  that `fqdn` and the live API was not seen to state, is `Protocol` (section 13.4, item 28). A
  record shown by several listings is taken once by its identifier only when every listing shows it
  at the same name with the same contents; one identifier at two names or with different contents is
  `Protocol`. An SRV record is listed at the name its service belongs to and again, with the same
  identifier, at its owner name, so its owner is `<service>.<protocol>.<stated name>` unless the
  stated name begins with these labels. The zone's listing states it a third time, with the zone as
  the stated name whatever name it belongs to (found by the live run of
  `live_timeweb_cloud_assumptions`, which failed on "one record at two names"), so that entry places
  nothing: it is the same record when another listing of the read shows its identifier, and
  otherwise the record has no owner, is at no name of an operation and is reported in `skipped` by a
  zone listing. So that an SRV record at the zone itself is listed, `list_rrsets` asks the listing
  of `<service>.<protocol>.<zone>` for each record left over and places it only when that listing
  states its identifier; leaving all of them unplaced was the alternative, and would have hidden the
  ordinary case. It is created through the path of the name its service belongs to with `service`,
  `protocol`, `priority`, `port` and `host`; the API has no weight and serves 0, so the client
  writes SRV at a name that begins with two underscore labels and only with the weight 0
  (`InvalidInput` before any request otherwise) and reads `<priority> 0 <port> <host>.`. An SRV
  record is updated and deleted through the path of the name its service belongs to (both done by
  the live run of `live_timeweb_cloud_assumptions`); where that name begins with an underscore, a
  delete through it is `404` and the path is the record's owner name, so the client chooses by the
  name and tries the other path when a delete is answered "not found". A `404` on the domain's
  answer or on the zone's listing is `ZoneNotFound`; a `404` on an update is `Conflict`; a `404` on
  a delete counts as done once a new read no longer shows the value. A `404` on a create is told
  apart by a lookup of the zone: `ZoneNotFound`, or the name has to become a subdomain first, which
  every name whose leftmost label does not begin with an underscore does, each for itself (`a.www`
  beside `www`). The client then adds the subdomain
  (`POST /v1/domains/{zone}/subdomains/{relative name}`; `409` means it exists by now) and sends the
  create again; it never deletes a subdomain (deleting one deletes its records with it). A name that
  begins with an underscore cannot be made a subdomain (`400` `bad_subdomain_name`) and needs none,
  so a `404` to a create there is reported as it is. The provider puts a TXT record
  `v=spf1 include:_spf.timeweb.ru ~all` at every new subdomain, and the client leaves it there: by
  the maintainer's decision of 2026-12-07 (decision 129) it deletes no record it did not write. A
  create at a name that needs a new subdomain leaves that record beside the record asked for, and an
  `INFO` event says that a subdomain was added. An application that wants only its own values in
  that TXT rrset removes the provider's value with `remove_txt_value`; a `set_rrset` of the TXT
  rrset at a name that already holds the record replaces the whole rrset, the record included, while
  one that adds the subdomain itself leaves it, since the record arrives after its read. A DNS-01
  challenge name begins with an underscore and gets no such record. A name that already is a
  subdomain gets none either. A CNAME at a name that needs a new subdomain is created as asked and
  sits next to that record (decision 129; the API accepted such a create, and a change of it, in a
  probe of 2026-12-06); the client refuses a later write of the CNAME set, after its read and before
  any write, until the application has removed the TXT record (`delete_rrset` of the TXT rrset, or
  `remove_txt_value`). If the call that adds the subdomain ends without a usable answer, the
  operation ends with the error, nothing is created and `maybe_applied` is true; a repeat finds the
  subdomain and creates the record. At the zone's own name the provider's name servers were seen to
  serve that SPF text although the API listed no TXT record there; after a TXT record at the zone
  was created and deleted, they served none; at a name below the zone whose TXT values were removed
  they answered NXDOMAIN (live run of 2026-12-06). A plan that would update or delete a record
  listed without an identifier, or write back one whose value, MX priority or SRV fields the listing
  does not state, is refused with `Protocol` before its first request (`check_plan`). Nothing is
  remembered between operations. TTL: a record written without `ttl` gets 600, by a create and by an
  update alike (a `PATCH` without `ttl` reset 3600 and 120 to 600), and no listing states a record
  without one. So every update sends the TTL the record is to have, the number as listed when it is
  kept, and a record written without a TTL reads back with the explicit TTL 600: no read reports
  "the provider's default". The level is therefore `Absent` (decision 126; section 13.4, item 25): a
  request for the provider's default is `InvalidInput` before any request, every create states its
  TTL, and the `ttl` setting is a number whose default is 600; `null` and a missing key mean that
  600, and `"provider_default"` is `Error::Config`. TXT values: the API refuses `"`, `\` and text
  outside ASCII, trims spaces at the ends, and stores a value with spaces inside or of 300
  characters as sent (served as strings of 255); the client writes, at both levels, printable ASCII
  without `"` and `\`, with no space at either end and no two spaces in a row, of any length, and
  refuses the rest (the TXT value operations before any request, `set_rrset` after its read and
  before any write; `txt_plain_only` is false; section 13.4, item 17). What the provider accepts and
  does not publish, all at names whose leftmost label begins with an underscore: an A and an AAAA
  record are listed and never served by its name servers; an SRV record whose service belongs to
  such a name is listed, and while it exists the name servers take no change of the whole zone (the
  SOA serial stands still and nothing written afterwards is served; observed twice, section 13.4,
  item 18). A CNAME, an MX and a TXT record at such names are served. `set_rrset` refuses an A or
  AAAA rrset at such a name and an SRV rrset whose service belongs to one with `InvalidInput` before
  any request; a record of these kinds that another writer made is still read and deleted, which for
  the SRV record is what lets the zone be published again, and a zone listing reports that record in
  `skipped`. A wildcard name needs its own subdomain like any other and is listed by its own name
  (section 13.4, item 18).
- `cloudflare`. Observed against the live API on 2026-12-06 (the five live tests, and probes of
  plain requests for what the tests cannot show; section 13.4, item 17). TXT: the API reads content
  in double quotes by zone-file rules and may store it in another spelling of the same value
  (`"\065BC"` as `"ABC"`, raw UTF-8 as `\DDD` escapes); content without quotes is the value itself,
  with its backslash escapes read as the octets they name and a backslash at the end dropped
  (observed on 2026-12-08: `a\065` served as `aA`, `a\\b` as `a\b`); content in double quotes that
  is not a sequence of quoted strings (`"open`, `"a" b`) is stored as sent and served as one string
  of its text. The client writes every value as its canonical text (quoted strings of at most 255
  octets with `\"`, `\\` and `\DDD`) at both levels, reads every form as the name servers serve it,
  and refuses before any write an empty value, which the API refuses (`400`, code 9007, observed on
  2026-12-07) (`txt_plain_only` is false). A zero octet was stored and served too (2026-12-08).
  Control octets, a tab, octets that are not UTF-8 and UTF-8 text of more than 255 octets were
  stored and served as sent (observed on 2026-12-08), and the client writes them since. A probe of
  2026-12-07 found spaces at either end kept inside quotes and dropped without them, two spaces in a
  row kept, and one quoted string of 300 octets stored and served as strings of 255 and 45. TTL (the
  same probe, Free plan): 60 to 86400 stored and served as sent, 59 and 86401 refused (code 9021),
  0, 1 and none stored as automatic and served with 300. Names and host names are stated in lower
  case without the final dot, CAA values and TLSA data in the case they were sent in, the records of
  a name newest first. Types (a probe of 2026-12-08): SSHFP, HTTPS (target `.` and a name) and SVCB
  (`alpn`, `port`) created by their `data` were stored, the HTTPS and SVCB target with a final dot,
  and served, and the client reads and writes them since (HTTPS and SVCB with the parameters `alpn`
  and `port`, and from a later probe that day `ipv4hint`, `ipv6hint`, `mandatory` and
  `no-default-alpn`, one address or key each, only the forms observed); a null MX and an SRV "no
  service" were stored and served and are written; a CNAME target with an escaped dot was refused
  (code 9007) and is not sent; a CAA value outside ASCII is stored as `\DDD` escapes and served as
  its octets, a backslash in one is dropped and a tab refused (code 9333), so the client sends the
  first and neither of the others. CERT, LOC, NAPTR, SMIMEA and URI were stored and served too, but
  the record model holds them in the generic form only, so the client does not write them; DS
  without an NS record at its name (code 9210) and DNSKEY away from the apex (code 9222) were
  refused. Zone identifiers: a records call under an identifier the API does not know, a deleted
  zone's included, is answered `403` with code 10000, like a call the token may not make; only an
  identifier that is not hex was answered `404` (code 7003, observed on 2026-12-08), which the
  client never sends. A read refused under a cached identifier drops it and looks the zone up by
  name once: no zone is `ZoneNotFound`, otherwise the read is repeated once and a second refusal
  stands (`Forbidden`). A write answered `403` is followed by one lookup by name and is never
  repeated: the same identifier and the refusal stands, no zone or another identifier and the write
  ends as `Conflict` (a delete after a new read, as for `404`). A delete or a `PATCH` of a record
  that is gone can be answered `404` (code 81044). On 2026-12-10, two clients deleting the same TXT
  rrset concurrently also received `400` with code 81044 on a delete by record ID. The client
  handles that delete through the same fresh read, so it can distinguish a vanished value from one
  recreated under a different ID. A wrong token on the read-only token check is answered `401`,
  code 1000. Listings state their page count (`total_pages`, 0 for an empty one; 110 records came in
  two pages of 100). The provider states its rate limit as 1200 requests in 300 s
  (`ratelimit-policy`); 1375 listings within 42 s were answered before the first `429`, with
  `retry-after: 300` and an empty body, which ends the call at once with `RateLimited` and that
  wait. A record created without `proxied` is not proxied, and the name servers added no CAA record
  to the CAA sets the tests wrote. A create of a record that exists already is answered `400`, code
  81058 (observed on 2026-12-08); the client does not read the code and reads again after any
  refused create. Record attributes the model does not carry (`comment`, `tags`, `proxied`,
  `private_routing`, `settings`) survive: a record that keeps its value is not touched, and a TTL
  change or the in-place change of a CNAME is a `PATCH` whose body carries the record type and only
  the changed field. A new record in an existing rrset takes over `proxied`, `private_routing` and
  `settings` when every record read agrees on them; when they disagree, a write that has to create a
  record is `InvalidInput`. A TTL of 1 means automatic and reads as the provider's default; a create
  and a `PATCH` with `ttl: 1` request it, also in place of an explicit TTL (`Requestable`; the API
  schema of `ttl` is the same for create and edit, "Setting to 1 means 'automatic'"). A requested
  explicit TTL for a proxied record is `InvalidInput`; the provider's default is what a proxied
  record has anyway (the API stores a proxied record created with `ttl` 120 as automatic, observed
  on 2026-12-08). Observed the same day (`live_cloudflare_foreign_attributes` on records a probe
  made proxied, with a comment, and differing in `proxied`): the client read them, refused an
  explicit TTL and a create into the mixed set without a write, replaced and shrank the sets and
  moved the CNAME, and every record it did not create or delete kept its `proxied`, `comment` and
  TTL; the new record of the proxied set was proxied. The client never dropped or altered an
  attribute it does not model. Tags are refused on a Free-plan zone (code 9300). The `ttl` setting
  accepts `"provider_default"` and, with the same meaning, the stored `1`. Both refusals are made in
  the record layer's `check_plan` hook, over the whole plan, before any write. The zone is found by
  exact name among the zones the token sees; of several with that name the active one is used, and
  more than one active zone in the token's listing is `Error::Config` (section 3.8). No setting
  selects a zone; a token granted on one of the zones only resolves it. Whether two active zones of
  one name can be listed to one token is not documented, so the case is refused rather than assumed
  away. TXT records in the kept reading (design section 4.4): the API stores quoted strings as sent
  and the name servers serve them so (observed on 2026-12-06 to 2026-12-09), so a kept write sends
  the record's canonical text, its strings quoted one by one; a kept read takes content that is a
  sequence of quoted strings string by string and other content as the string it is served as, in
  cuts of 255 over 255 octets (unquoted content of 300 octets was listed as one word and served as
  255 and 45, 2026-12-09); quoted content in a shape not seen listed (two strings with nothing
  between them, which the API stores with a space put in, and an empty string in any form but
  `"a" "" "b"`) is non-canonical data. Observed on 2026-12-09 and offered: `"a" "" "b"` written,
  listed and served string by string; UTF-8 in strings of 254 and 46 octets listed with `\DDD`
  escapes, cuts kept, served so. A record with an empty string in any other form is refused after
  the read (empty content was refused, code 9007; an empty string first or last beside others, two
  in a row or with more strings around it was not tried; decision 149 (7)), and so is a set in which
  a record to be created or changed holds the joined value of another record of the set in other
  strings (the API refuses an identical record, code 81058; such a pair was not tried). SOA: a probe
  of 2026-12-09 in a zone created for it and not delegated (Free plan) found
  `PATCH /zones/{zone_id}/dns_settings` refusing every SOA field within the documented bounds with
  code 1003, after the bounds themselves (code 1007, the API page's ranges); the settings read back
  unchanged, report no serial and a `ttl` (3600) that is not the TTL the SOA is served with (1800,
  `min_ttl`). So neither `get_soa` nor `update_soa` is offered; `soa_serial` is `Provider`, as the
  served serial moved on its own. The apex NS set is not written: an NS record created at the apex
  of that zone was taken and listed, and the name servers went on serving the two assigned name
  servers alone; `ns_ttl` was refused (code 1003). DS is written from its `data` fields at a name
  with an NS set, where the probe of 2026-12-09 saw it taken, listed with the digest in upper case
  and served at once; at a name without one the API answers `400`, code 9210, which the client
  returns as `Error::InvalidInput` with that code (its read is of the name and type written, so it
  cannot refuse before the request).
- `digitalocean`. A host name stated as exactly `@` is the domain's name (observed on 2026-12-08 for
  CNAME, MX, NS and SRV). Observed against the live API on 2026-12-06: the API takes the value of a
  CAA record with the tag `issue` or `issuewild` only as a domain name with a final dot, which the
  client adds on a write and removes on a read; a value with parameters, an empty one and `;` are
  refused after the read of `set_rrset` and before any write. An update of an MX record without
  `data` is refused, so an update of a CNAME, MX, NS or CAA record states the value again. The
  provider's name servers answer a changed or deleted rrset from a cache for up to the TTL it had,
  and a new name at once unless it was asked for while it did not exist: that negative answer was
  kept for minutes, differently per server, and the zone's SOA states a negative TTL of 1800 s, so
  an application never asks the name servers for a name before writing it. The default propagation
  timeout was 180 s, twice the longest wait of the live tests of 2026-12-07 rounded up to whole
  minutes (63.9 s, the absence of a deleted set that had been served with a TTL of 60), and the note
  at it in `meta.rs` says what an application that adds a value to an existing rrset has to wait
  for. A TTL below 30 is refused and one of 2147483647 is stored as sent (a probe of the same day),
  so the client accepts 30 to 2147483647; a record created without a TTL gets 1800, which never
  happens through the client, since it sends a TTL with every create. TXT (a probe of the same day):
  the API takes `data` as the value itself, states it back as sent and serves its octets, a value of
  300 octets as strings of 255 and 45; a double quote is an octet like any other, so `"two words"`
  sent with the quotes is served with them; every `data` with a backslash is refused (`422`, "Data
  does not support newlines"). The client reads and writes `data` as the value at both levels
  (`txt_plain_only` is false) and refuses a value with a backslash, one that is not UTF-8, an empty
  value and a control character (the TXT value operations before any request, `set_rrset` after its
  read and before any write). A probe of 2026-12-07 settled the last forms: a space at the start or
  at the end, and two spaces in a row, are stated back and served as sent, so the client writes
  them; an empty `data` is refused (`422`, "Data can't be blank"); a tab is stated back as sent and
  served without it (`a<TAB>b` as `atb`), so control characters stay refused. Names are stated
  relative to the domain, in lower case whatever case they were sent in, and `@` for the domain
  itself; host names in values absolute without the final dot, in lower case; a CAA `issue` value
  without the dot it was sent with; the records of one name in the order they were created. The name
  servers serve the TTL as stored (30, 86401 and 2147483647 were asked; a record created without a
  TTL is served with 1800). A probe of 2026-12-08: edits of NS, CNAME and CAA `issue` without `data`
  are refused like MX; the listing's `name` filter is exact; CR and other control characters in TXT
  are served altered. A second probe the same day found CAA `issue ";"` and `issuewild ";"` and an
  SRV "no service" (priority, weight and port 0, target `.`) served by the three name servers as
  sent, so the client writes those forms (`;` without the final dot of a domain name); the root as
  any other SRV target and as an MX exchange stays refused (the API refuses a null MX). The SOA is
  listed as a record (`@`, `data` 1800, observed on 2026-12-08) and the API's type table says it
  "Can only have ttl changed". The probe of 2026-12-09 in a throwaway domain that was never
  delegated settled it: the SOA record's `ttl` (by `PUT` or `PATCH`) sets the SOA rrset's TTL,
  MINIMUM and the zone file's `$TTL` at once, and the record's `data` mirrors it; 30 is refused
  (`422`, "TTL for SOA must be at least 300 seconds"); a change of `data`, alone or as a whole SOA,
  is answered `200` and ignored; the delete is refused (`422`); the zone file (`zone_file` of
  `GET /v2/domains/{name}`) holds the SOA on one line, its serial moving with every change of the
  domain, while the name servers serve serial 0 (the delegated test domain too). So `get_soa` reads
  the TTL from the record and MNAME, RNAME and the four times from the zone file, and reports no
  serial (a number no server serves); `update_soa` offers MINIMUM and the TTL together, at least
  300, by a `PATCH` of `ttl` alone; `soa_serial` is `Provider`, the zone file's. The `$TTL` it also
  sets is the TTL a record without its own would get; every listed record carries its own, and the
  client always sends one. NS records at the apex were created at `@` and deleted by identifier one
  at a time, the provider's own included, each taken and served (converging within a minute or two):
  the apex NS write is `Writable`, through the per-record layer (creates first), an NS record at the
  apex created at `@`.

  The current default propagation timeout is 300 s. The largest completed wait in the 2026-12-10
  final-series tests was 132.4 s. The default is twice that wait rounded up to whole minutes.

- `vk_cloud`. Two zones of the project with one name and different identifiers are `Error::Config`
  (section 3.8; lego takes the first match); no setting selects one. The documented update (`PUT`)
  carries no TTL and, for A, AAAA and SRV, no value, so a replacement deletes and creates records,
  except a CNAME, which is replaced by one in-place `PUT` of its target. A TTL change of a record
  that stays (a CNAME changed in place included) is refused with `InvalidInput` in `check_plan`,
  before any write. The zone (`GET /v2/dns/{DnsUuid}`, `Dns_Get`) carries the SOA fields: `get_soa`
  reports `soa_primary_dns`, `soa_admin_email` as RNAME, `soa_serial`, `soa_refresh`, `soa_retry`,
  `soa_expire` and `soa_ttl` as MINIMUM (the OpenAPI: the negative-caching TTL), and no TTL. The
  zone's update (`PUT`, `Dns_Update`) has the one member `soa_admin_email`, so `update_soa` changes
  RNAME alone, with nothing else in the request. RNAME maps to the address with its first label as
  the local part (an escaped dot a dot) and its other labels as the domain, without the trailing
  dot; an RNAME whose local part holds another octet than a letter, a digit, `-`, `_`, `+` or `.`,
  whose other labels hold another octet than a letter, a digit or `-` (RFC 1123 section 2.1; an
  address such as `admin@ex@ample.org` would not map back), or that has no domain, is refused before
  any request, and an address read that does not map back is reported as no RNAME. From the
  documentation; not yet run against the live API. The apex NS set is not written.
- `yandex_360`. What follows was observed against the live API on 2026-12-06 (the live tests, a
  probe of plain requests, the listing afterwards, and the domain's two name servers; the client's
  modules repeat each observation where it is used). Names: the listing has no filter by name or
  type and states every record name relative to the domain, without a trailing dot, `@` for the
  domain itself, where the list page calls the field the "full domain name" (section 13.4, item 27).
  The client reads a name without a trailing dot as relative, whatever it looks like, and writes
  names relative to the domain, `@` for the apex; the TXT value operations do not write at the apex.
  A create with a trailing dot is refused, one with upper-case letters is stored in lower case. TXT:
  the API takes the value itself and lists it in the escapes of zone-file text without the quotes
  around it (`\"`, `\\`, `\DDD` for every octet outside printable ASCII), and the name servers serve
  the octets that were sent. It removes spaces at the ends of a value, lists a value that ends with
  a quote without that quote, and refuses 300 characters. The client therefore sends the value
  itself at both levels and decodes the listed form, and refuses (the TXT value operations before
  any request, `set_rrset` after its read and before any write) a value with white space at either
  end, with a quote at its end, with a control character, that is empty, longer than 255 octets or
  not UTF-8; `txt_plain_only` is false and the client's own check does the refusing. A listed text
  that is not in the escaped form (an unescaped quote, a lone backslash at the end) is non-canonical
  data at record level and a value of nobody in the TXT value operations. Names inside values: a
  CNAME target and an MX exchange sent without the trailing dot are stored with a dot appended, as
  absolute names; the client sends the absolute name with the dot and reads either. NS is written
  and read in the field `target`. A CAA value is sent and listed without quotes around it and served
  as the property value; the documentation describes it between quotes and says the edit request has
  no CAA fields, so a CAA record is still never edited: a TTL change of a CAA set that stays is
  refused, and its values are replaced by creates and deletes. A CNAME is replaced in place by the
  edit call. An edit that changes only a TTL states the record's value again: for a TXT record the
  decoded value, not the escaped text of the listing, and a TXT record whose listed text cannot be
  decoded is not edited (`InvalidInput` after the read and before any write). TTL: required in every
  create (`400` without one), 0 to 2147483647 accepted. A create of a record that exists already is
  refused with the same `400` and generic message as an invalid record, so a create that is refused
  is followed by a new read of the name, and counts as done when the value is there. Paging: the
  client asks for 1000 records a page (accepted; the API's own default is 10, not the documented 50)
  and reads a listing again, three times in all, when its pages repeat a record or do not hold the
  `total` they state. The name servers served a new rrset after two to more than thirteen minutes,
  and a deleted one for up to about thirteen minutes after its delete (2026-12-07), each name
  standing for several machines that are not updated together; the default propagation timeout was
  1680 s, twice the longest wait then seen to end (828 s), in whole minutes. On 2026-12-12, a
  readiness wait completed in 1659.6211935 s on clean commit `7fec3ac31545`; the default is now 3360
  s, at least twice that wait in whole minutes. Separately, the readiness recommendation is a
  60-second stability window with two configured resolvers (section 8.16); it does not add a sleep
  to the propagation timeout.
- `yandex_cloud`. The strict write must repeat the existing set exactly, including fields this crate
  does not model, so the client keeps the JSON object it read and sends that object as the deletion.
  TTL travels as a JSON string. What follows was observed against the live API on 2026-12-06 (a
  probe of plain requests, the listing afterwards, and the zone's name servers; the client's modules
  repeat each observation where it is used). Record set names: the client sends the absolute
  lowercase name with the trailing dot in `getRecordSet` and `updateRecordSets`, the zone's own name
  for the apex. The API stores such a name as sent and states every name that way; a name without
  the trailing dot is taken as relative to the zone even when it ends with the zone's name
  (`n.example.org` in `example.org.` becomes `n.example.org.example.org.`), and a name with an
  uppercase letter is refused (`400`). Until then the client sent the name relative to the zone and
  `@` for the apex, as lego does; the relative form works, `@` was never observed, and the absolute
  form needs neither. Names inside values: the documentation's examples spell them with the trailing
  dot and describe the fields as an "FQDN", say nothing of dotless names or `@`, and show dotless
  names that are plainly absolute in the ANAME section; its statement of the master-file format
  stands in the TXT section. The API accepts a CNAME target and an MX exchange without the trailing
  dot, lists them as sent, and its name servers serve them as absolute names (`target.example.net.`,
  `www.`, `mx.example.net.`), not relative to the zone. The client therefore reads such a CNAME or
  MX value as the canonical absolute name, which is what the inspector sees; it does not rewrite the
  provider's text for that: asking for the value held is `Unchanged`, and a write that changes
  another member of the set sends this one back as read. Chosen over keeping the value non-canonical
  because the meaning is now known and a caller comparing the listing with DNS would otherwise see a
  difference that does not exist. For NS, PTR, SRV, SVCB, HTTPS and ANAME the dotless form was not
  observed, and `@` for no type: those stay non-canonical data (section 4.9), never read as relative
  or as absolute. Names are written absolute with the trailing dot. TLSA: the record types page does
  not list it and earlier versions of this design said the API does not accept it; the live API
  accepted a TLSA record set and listed it as sent, so the client reads and writes TLSA (the name
  servers serve it as written, seen later that day). Errors: bodies are `{code, message, details}`
  with the gRPC code number. A failed condition of the strict call is `400` with code 9 whichever
  condition failed, where the documented mapping gives `409` and `404`; three messages tell them
  apart ("Some of added RecordSets already exist", "Some of deleted RecordSets have been changed",
  "Some of deleted RecordSets not found"). The client does not match on them: after any refusal it
  reads the set again, and a set that differs from the one the write was conditional on is
  `Conflict` (then `PreconditionFailed` or a repeat, section 3.4), a deleted set that is gone is a
  success, and an unchanged set leaves the refusal as it is. A missing record set and an unknown
  zone identifier are both `404` with code 5, so a `404` under a cached zone identifier is still
  followed by `DnsZone.get`. A folder identifier that does not exist is `400` with code 9 and
  "Folder with id ... not found"; it stays `Rejected` with that message, because only the wording
  tells it from another failed precondition and no client classifies by wording. Operations: every
  `updateRecordSets` was answered with an operation already done, and a read right afterwards showed
  the new state, so the client asks the Operation API only when the answer says `done: false`, which
  the API documents and the run never showed (section 13.4, item 40). JWT: the token endpoint
  accepted an `iat` up to 900 seconds ahead of the host's clock and up to 3000 seconds behind it and
  refused only a lifetime over an hour, so `iat` gets no allowance (item 41). TTL 0 and 2147483647
  were accepted and read back. The name servers served a new set at the first look and no longer
  served a removed one after about 6 seconds; the provider states no propagation time, and
  `default_propagation_timeout` stays `None`. TXT is read by one rule at both levels (section 11.2).
- Yandex Cloud, second probe of 2026-12-06 (additions to the note in section 11.3). `@` as a record
  set name is the zone itself and `getRecordSet` reads names as `updateRecordSets` does; the client
  still sends only the absolute name. An SRV and an HTTPS target without the trailing dot are served
  absolute like a CNAME target and an MX exchange, so those values, and SVCB values by inference
  from HTTPS, read as the canonical absolute name; an NS value without the dot was accepted but its
  served form not seen, and NS, PTR and ANAME values without the dot stay non-canonical. HTTPS
  `alpn` is stored quoted or unquoted as sent; both read as one value and the client writes it
  unquoted. A CAA value with `\"` is accepted and served as written and is now sent; other escapes
  outside TXT are not. In TXT, `"a""b"` is two strings and is read so, `""` is one empty string, an
  escape outside quotes is decoded, an element over 1024 characters is refused, and one value in two
  spellings is refused as a duplicate. TLSA is served by the name servers as written.
  `live_yandex_cloud_assumptions` passed on the live API with the absolute names, the TXT escapes
  and TLSA.
- Yandex Cloud, standard probes of 2026-12-07 (additions to the two notes above; section 13.4, item
  17, has the details). NS, PTR, SVCB and ANAME values without the trailing dot are served absolute
  and are now read as the canonical absolute name; `@` is refused as CNAME, ANAME, NS, PTR and MX
  data and accepted as an SRV and SVCB target, served as the root, and is read so for SRV, SVCB and
  HTTPS. CAA tags beyond the documentation's five, SVCB and HTTPS `ech` and numbered keys are stored
  and served as sent and are now written; `echconfig` is served as `ech` and read so; a CAA
  backslash is served dropped and is still not sent. TXT strings that touch (`"a"b`) are two
  strings. An addition over the account's quota of record sets is `429`, code 8, with a
  `QuotaFailure` detail and no `Retry-After`: the client reports it as `Error::Rejected` (a
  permanent refusal) through the transport's `not_rate_limit` hook, not as a rate limit. One request
  takes at most 1000 additions; the client sends one.
- Yandex Cloud, 0.5.0. TXT records in the kept reading (section 4.4): the strings of the master-file
  reading of an element are what the name servers serve (the observations above), so a kept read
  takes them, each string kept, and a kept write sends the record's canonical text, its strings
  quoted. The kept probe of 2026-12-09 saw `"a" "" "b"`, one quoted string of exactly 255 octets,
  and `"ab"` next to `"a" "b"` in one set taken, listed as sent and served as written: the API's
  duplicate rule compares the strings of the elements, not their joined values. So these are
  written, and the refusal of a new element whose joined value another element holds in other cuts,
  which waited for this observation, is gone. A quoted string of 256 octets was stored cut (255 and
  1), as one of 300 was on 2026-12-06; a kept write never sends a string over 255. Not written, not
  observed: every other form with an empty string beside others (decision 149 (7)); an element of
  such a form another writer stored reads as non-canonical data, as listed. The SOA and the apex NS
  set, after the throwaway-zone probe of 2026-12-09 (section 13.4, item 47): a new zone holds an SOA
  set of TTL 3600 and an NS set of the provider's two name servers; each of the eight fields, MNAME
  included, and the SOA TTL, changed by an `updateRecordSets` that deletes the set as read and adds
  the changed one, was taken, read back and served at once by the assigned servers, which answer the
  undelegated zone. `update_soa` therefore offers all eight, written that way (the data element
  carries every field, so the serial as read is sent where the update names none; the deletion makes
  the write conditional on the read). The API took a smaller serial, so the layer's RFC 1982 check
  is the only guard; a write below the apex left the serial as it was, confirming `soa_serial`
  `Application` (documented: the service "does not change the SERIAL field value"). The apex NS set
  widened by a target, reduced to a target without the provider's servers, and put back was taken
  each time: `apex_ns` is `Writable`, not `WritableKeepingProviderServers`; the record layer's rule
  (only under `Expect::Matches`, never deleted) holds the apex. A stale deletion of the SOA inside
  `updateRecordSets` (documented "Deleted record is not found") was not probed (item 58).
- `azure_dns`. Azure Resource Manager (`management_url`, default `https://management.azure.com`),
  API version `2018-05-01` (the only stable one; lego's `armdns` v1.2.0 uses it), every path below
  `/subscriptions/{subscription_id}/resourceGroups/{resource_group}/providers/Microsoft.Network/dnsZones`.
  Authentication is OAuth 2.0 client credentials with a client secret at
  `{login_url}/{tenant_id}/oauth2/v2.0/token` (default host `https://login.microsoftonline.com`),
  form body `client_id`, `scope`, `client_secret`, `grant_type`. The scope defaults to
  `https://management.azure.com//.default`, as the identity platform's section on the trailing slash
  and `.default` prescribes for Resource Manager, and is a setting of its own, not derived from
  `management_url`: the documentation states the identifier for the public cloud only. The token is
  cached and renewed before `expires_in`; `check` always obtains a new one. A `400` from the token
  endpoint is `Auth`, as is a `401`. The client secret travels only in that form body; `login_url`
  therefore receives the secret and `management_url` the token, and both settings must be trusted
  like the credentials (section 5.1). The zone name is a path key (no identifiers to cache). Reads
  are `GET …/{zone}/{type}/{name}`; a `404` is "no record set" (as lego reads it), and the zone is
  then read: its `404` is `ZoneNotFound` (assumed). Writes, each sent once: `PUT` with the whole
  record set and `If-None-Match: *` (create) or `If-Match: <etag as returned>` (replace), and
  `DELETE` with `If-Match`. The status of a failed condition is not documented, so any refusal of a
  write is followed by a new read: a record set that appeared, vanished or has another etag is
  `Conflict` (the layers then run the operation once more from the read), otherwise the refusal is
  `Rejected` with `error.code` as the provider code. A `DELETE` answered `204` ("not found") or
  refused is done when the new read finds no record set. The body of a replacement is the properties
  as read without `fqdn` and `provisioningState`, with the type's record property and `TTL`;
  `metadata` is kept, and record objects of values that stay are sent back as returned. A record set
  with `targetResource.id` (alias) is skipped in a listing (`NotPlainRecords`) and refused by every
  operation (`Rejected`, status `None`); one with a property the reference does not list is read but
  not written (assumed, conservative); a listed set of a type outside the ten of `2018-05-01` is
  skipped as `NotPlainRecords`. Names inside records are written without the trailing dot and read
  as absolute (the documentation's examples). TXT: a record is a list of strings; a string of
  printable ASCII without `"` and `\` stands for itself (assumed for the space); values are split
  into strings of at most 255 octets; any other record is a foreign value kept as non-canonical
  data. Listings send no `$top`, take only the `$skipToken` of `nextLink` (spelled with a literal
  `$`, as the documentation's example) and never request the link; that the link carries nothing
  else the service needs is assumed (the documentation says to request it). They end at a page
  without `nextLink`, also an empty one; an empty page with a `nextLink` is followed. A link without
  `$skipToken`, a token that does not advance and a repeated page are `Protocol`, and the shared
  page limit bounds a run of empty pages. Zones with `zoneType` `Private` are left out (defensive).
  `429` with `Retry-After` is handled by the transport, also for
  `RetryableErrorDueToAnotherOperation`: reads are repeated, writes end with `RateLimited`. A
  national cloud needs `management_url`, `login_url` and `scope` (the defaults are the public
  cloud's). Removing the last TXT value deletes the record set together with its `metadata` (section
  3.5; no source says the service keeps a TXT record set without records). The documented limits (20
  records per set, 400 per TXT set, 4,096 TXT characters per set, raisable through support) are not
  checked before a request. SOA and the apex NS (section 3.6, from the documentation; not yet run
  against the live API): the SOA is the record set `SOA/@`, read by `get_soa` (every field and the
  TTL) and changed by `update_soa` with the conditional `PUT` of every write (`If-Match`): the
  record object as read with the named fields changed, so that a serial the update does not name
  goes back as the record set holds it under that condition. "You can modify all properties of the
  SOA record except for the `host` property": MNAME is not offered. RNAME travels as `email` in the
  name form the API returns, without the trailing dot; one whose text needs an escape, which a dot
  in the mailbox's local part does ("doesn't currently support the use of a dot (.) before the
  '@'"), is refused before any request. The serial "isn't updated automatically": `Application`. The
  apex NS record set is written by `set_rrset` under `Expect::Matches` and keeps the name servers
  Azure DNS assigned ("removing or modifying the prepopulated Azure DNS name servers isn't allowed";
  `WritableKeepingProviderServers`): its write reads the zone (`nameServers` of Zones Get) after the
  read of the set and before the `PUT`, and a set without one of them is refused there, before any
  write. A read of the set alone is one request, as in 0.4: the check needs the zone only when
  something is to be written.
- `desec`. API `https://desec.io/api/v1`, `Authorization: Token <token>`. The zone name is the key
  of every path (no identifiers to cache); the owner is the `subname` relative to the zone, `@` in a
  path and `""` in a body. Reads are `GET …/rrsets/{subname}/{type}/`; a `404` covers a missing
  rrset and a domain the account does not own, so the domain is then read. Writes, each sent once:
  `POST …/rrsets/` (a `400` on create is followed by a new read: an rrset found there is
  `Conflict`), `PATCH …/rrsets/{subname}/{type}/` with `records` and `ttl` (a `404` is taken for
  "gone since the read", `Conflict`: assumed), `DELETE` (`204` also for a missing rrset; a `404` is
  the domain, reported by a new read). A record list over 4091 entries or over 64,000 characters of
  JSON is refused before the write (documented limits). Record content is presentation format
  (documented): values are written as canonical text and read with the strict parser; a name without
  the trailing dot and unquoted TXT are non-canonical data. Escapes are documented for TXT only, so
  a value of another type whose canonical text needs a backslash is not sent unless already held.
  Listings always send `cursor=` (so a listing of any length is in pagination mode), read every
  `Link` field line (a list-valued header may be split, RFC 9110 section 5.3; the transport's
  `Response::header_fields` returns all of them) and follow only the `cursor` of the `rel="next"`
  link, never the URL; they end at a page without `next`. A `Link` field that is not readable text
  or not in RFC 8288 form, a `next` link without a cursor, an empty page with a `next` link, a
  cursor that does not advance and a repeated page are `Protocol`, never a shorter listing. `check`
  reads the first page of the domain listing and each domain. The message is `detail`, else the
  strings of the body; no machine-readable error code is documented for these calls, so errors carry
  no `ProviderCode`. `429` with `Retry-After` is handled by the transport (reads repeated when the
  wait is at most 30 s, writes end with `RateLimited` with the wait and `maybe_applied` false). The
  documented limits (rate-limits page, per account unless stated, sliding windows): reads 10 a
  second and 50 a minute; rrset writes 2 a second, 15 a minute, 100 an hour and 300 a day per
  domain; 2000 requests a day per user. Writes to one domain are spaced by `min_write_interval_ms`
  (a gate per domain, which spaces like the `RateGate` of section 5.7), 5000 ms by default: 12
  writes a minute, three below the per-minute limit, as margin for requests that arrive closer
  together than they were sent. A write that waits at its gate reads the rrset again after the wait
  and is sent only when the rrset is as the operation read it, else `Conflict` with nothing written:
  the wait would otherwise stand between the read and the write and widen the window in which
  another process loses its change from one round trip to the interval or more; the gate records the
  write after that read. Reads are not spaced: an operation is one read, a second one when its write
  waited, and at most one write, so a paced series reads well below 50 a minute, and a short read
  throttle is waited out by the transport. No spacing keeps a client within 100 writes an hour (at
  the default pace that many take about 8 minutes) or 300 a day; past them a write ends with
  `RateLimited` and the provider's wait. TTL 1 to 86400 is accepted by the client; the floor is the
  zone's `minimum_ttl`, set by the provider per domain and not read ahead, so a lower TTL costs one
  write and comes back `Rejected`; default 3600 (the documentation's "common choice", lego's
  default). Token policies restrict writes while reads stay allowed, so `check` can pass for a token
  that may not write; a token's `allowed_subnets` may refuse requests from other addresses (answer
  not documented). Bulk writes are not used.
- `dnsimple`. Every path starts with the numeric account: `account_id` from the settings, or for an
  account token the account of `GET /whoami`, read on the first call that needs it and kept for the
  client's life. A user token without `account_id` is `Config`; only `check` compares `account_id`
  with an account token's own (a wrong one otherwise shows as `ZoneNotFound`, the provider's 404).
  Record reads list the zone's records by `type` only and match the name on the client's side (the
  `name` filter's handling of case and of `""`, the apex, is not documented). A record with
  `system_record` is never updated or deleted (`check_plan`, `InvalidInput`); a name and type with a
  record whose `regions` are not empty or `global` is refused (`Rejected`) and skipped in listings
  (`NotPlainRecords`). Host names are written without a trailing dot, as every API example states
  them. The API defines 404 as "doesn't exist or ... doesn't have permissions": a 404 to a create is
  `ZoneNotFound` only when a read of the zone is 404 too, and a 404 to an update or a delete by
  identifier is the provider's refusal when a new read still finds the record (otherwise the record
  went away: `Conflict` for an update, done or `Conflict` for a delete as before). Listings send
  `per_page=100` and follow `pagination`: the stated `current_page` must be the one asked for, a
  page before the last must not be empty or repeat the previous one, and the items must add up to
  `total_entries`, else `Protocol`; totals that change between pages are `Transient` (the zone
  changed while it was read). The documented quota answer (429 with `X-RateLimit-Reset`, no
  `Retry-After`) gives the wait (section 5.3): a read waits for a window that ends within the
  transport's inline bound (30 s) and is repeated, otherwise `RateLimited` with the wait; writes are
  sent once. Lego's cleanup deletes every TXT record at the name; the client deletes only the
  records holding the value. `get_soa` reads the SOA system record of the listing (every field and
  its TTL); it "cannot be edited", so `update_soa` is not offered, and DNSimple "adds one each time
  you change a record" to the serial (`Provider`). The NS records at the apex, system records, are
  written by `set_rrset` under `Expect::Matches` through their own endpoint, "Update zone NS
  records" (`PUT …/ns_records` with `ns_names`, Public Beta; the record endpoints refuse system
  records): the record layer reads them and plans its creates and deletes, `check_plan` turns the
  plan into the names the set is to hold, and the first request of the plan sends them in one `PUT`,
  the rest sending nothing. This is the lead's choice (decision 147): the per-record layer already
  gives the read, the `Expect::Matches` comparison, the name's lock and the outcome, and a whole-set
  hook in `src/rrsets.rs` would serve this one provider only. The `PUT` carries no condition, so an
  NS record another writer adds after the read is dropped (`ReadThenWrite`). The reference says
  "Update the NS records for a zone"; that the call replaces the set is inferred, so the client
  checks the answer, which lists the zone's NS records: a list other than the names sent is
  `Protocol` with `maybe_applied` true. The endpoint takes names only, so a plan that changes a TTL
  is refused before any request; `400`, `402` (outstanding payments), `404` and `412` ("if the
  account doesn't have access to the name server sets feature"; whether `ns_names` alone needs the
  feature is not stated) are `Rejected`. Whether the new records come back as system records, and
  with which TTL, is not documented (the example shows system records of TTL 3600); not yet run
  against the live API.
- `edgecenter`. Shares the implementation of `gcore` (`providers/gcore_shared`), configured by its
  own specification, with the same record types (no DNAME). EdgeCenter spaces its requests
  (`min_request_interval_ms`, default 250 ms, the documented 4 per second). Its specification lists
  `409` for a create without saying what it means, so, as for Gcore, any refusal of a create, `409`
  included, is followed by a read, and only an rrset found there makes it `Conflict`. The SOA is the
  zone's settings (`GET` and `PUT /v2/zones/{name}`, `OutputZone` and `InputZone` of the
  specification; the knowledge base: the values entered "will be assigned to the SOA record"):
  `get_soa` reads `primary_server` (MNAME), `serial`, `refresh`, `retry`, `expiry` (EXPIRE) and
  `nx_ttl` (MINIMUM); `update_soa` changes those, MNAME in `soa_fields_by_plan`
  (`can_edit_primary_ns` of `GET /v2/tarifflimits`, which the client does not consult: a plan's
  refusal is the provider's answer, a value kept is found by the read after the write). The `PUT`
  resends every `InputZone` member as read (`name` and `idn_name` are required; `enabled` defaults
  to true, so leaving it out could enable a disabled zone), with the named fields changed and the
  serial only when named. RNAME (`contact`, called an e-mail address with a name as its example) and
  the SOA's TTL (no member) are not offered; who moves the serial is not documented. Whether a body
  that carries `primary_server` unchanged is refused on a plan without the right is not documented
  either: every write resends it as read. Not yet run against the live API. The apex NS set is not
  written.
- `gandi`. Authentication is a personal access token only: the deprecated API key cannot be created
  any more by an account that has none (authentication page) and is not offered. A wrong, expired or
  insufficient token is `Forbidden`, not `Auth`: the reference answers a bearer token that "has
  expired, does not have enought permission or does not exists" with `403` (its `401` is for "a
  wrong API Key"), and the cases cannot be told apart. The zone listing sends `sharing_id` when it
  is set; record routes do not (none is documented for them). TXT value operations use
  `PATCH …/records/{name}/TXT` with `add_rrset_values` or `remove_rrset_values`, so a foreign value
  is never part of a request; the `PATCH` carries `rrset_ttl` with the TTL the read stated (the
  reference does not say what a change without it does to the TTL, and its only example sends it),
  and none when the read stated none. A `200` to the `PATCH` counts only when the rrset it states
  holds the added value, or no longer holds the removed one (compared as decoded values); an answer
  without values is confirmed by a read; otherwise `Protocol`. A new rrset is created with `POST`,
  whose documented `409` (other values) or `200` (same values) for an existing rrset is `Conflict`,
  and any other success status `Protocol`. The last value is removed by the same `PATCH` (`204`, "no
  longer exists"); the TXT value operations never send `DELETE`. Record-level writes are one `POST`
  or `PUT` with all values and a TTL; the client always sends a TTL (an rrset read without
  `rrset_ttl` reads with no TTL stated and is written back with the `ttl` setting). A `404` on an
  rrset read is followed by a domain read; a `404` there is `ZoneNotFound`. A `404` on a `PATCH`
  remove or a `DELETE` is done only when a new read no longer finds the value or the rrset. Inside
  values, a name without the trailing dot (the reference shows both spellings and does not say
  whether it is relative) is non-canonical data; names are written with the dot. TXT is read `Auto`
  (quoted text as presentation, bare text without whitespace or `"` as the value, anything with a
  backslash non-canonical) and written as one quoted string of at most 255 printable ASCII octets
  without `"` or `\`, at both levels. Listings page by `page` without `per_page` until an empty
  page; `Total-Count` is a cross-check, and a repeated page is `Protocol`. The provider's error
  `code` (an integer) is carried as `ProviderCode`. The mock models the `PATCH` cases the reference
  leaves open in several readings (`PatchReading`: TTL kept or reset to a default, duplicate add
  ignored or refused, absent remove ignored or refused, missing rrset `404` or created by an add),
  and the tests run the client under each. The NS rrset at the apex (`ApexNs::Writable`, under
  `Expect::Matches`): NS records at `@` are the zone's ("Retrieve this domain's nameservers":
  "Either there are no NS records on @ and the 3 hashed nameservers are returned … Or some NS
  records exist on @ and it will return those"), so its read is the rrset when there is one and
  otherwise that route's answer, the default servers, which serve the zone without records; a write
  is the replacement of the rrset, or its create when the read was the default servers. A `404` from
  the name-server route triggers a fresh domain read. A missing domain is `ZoneNotFound`. If the
  domain is still visible, the undocumented `404` is a `Protocol` error. A successful response with
  an empty name-server list is also a `Protocol` error. Errors from the domain read propagate. The
  listing holds the records only. The SOA is not offered: whether the API lists it or takes a write
  is not documented. Not yet run against the live API.
- `gcore`. One implementation (`providers/gcore_shared`) serves `gcore` and `edgecenter`, each
  configured by its own specification. The API token goes in `Authorization: APIKey`. A 404 on an
  rrset is followed by a zone lookup. Dynamic rrsets (pickers, filters, a filter set or rrset
  metadata) are skipped in listings and never written; a non-zero `filter_set_id` is treated as
  dynamic (assumed). Any refused create is followed by a read, and only an rrset found there makes
  it `Conflict`, since Gcore documents no answer for a create of an existing rrset. Listings end on
  an empty page; `total_amount` is a cross-check, and a repeated page is `Protocol`. `name` and
  `type` may be missing from a single-rrset answer. TXT `content` is one string: at Gcore with
  backslash escapes, as observed on 2026-12-07 (`\DDD` an octet, `\` before another character that
  character, a surrounding pair of double quotes removed when written), so a value is written with
  `\` and `"` escaped, and a listed string the observations do not settle (one that begins or ends
  with a bare `"`, a `\` at its end or before digits that are not an octet) is non-canonical; at
  EdgeCenter the raw value, plain only. At EdgeCenter SOA is read only; Gcore's API holds no SOA (a
  read of it was answered `404` and the listing held none, observed on 2026-12-07), so SOA is not a
  type of the Gcore client. A TXT value operation whose write or delete ends in an error that may
  have been applied is settled by a new read (the value there, the records as written, or the rrset
  gone), at both providers: at Gcore one of two simultaneous creates of one rrset was answered `500`
  while the rrset held the value (observed on 2026-12-07). Gcore's zone settings carry the SOA as
  EdgeCenter's do (`PUT /v2/zones/{name}`, "Update DNS zone and SOA record."); the shared code reads
  and writes them for both, and `SoaForm` carries what was observed at Gcore alone. The probe of
  2026-12-09 in a throwaway zone that was never delegated (Free plan): `nx_ttl` is served as MINIMUM
  and as the SOA's TTL (1 to 3600; 0 and 3900 refused), so the two are offered together; REFRESH,
  RETRY and EXPIRE were taken and served; REFRESH 0 was answered `200` and became the default, so it
  is refused before any request; a changed `contact` or `primary_server` was refused by the plan ("…
  editing is prohibited by the tariff"), and neither is offered, since the form a plan that allows
  them keeps is unknown; RNAME is read from `contact` `<label>@<domain>` as `<label>.<domain>.`, the
  form served, and other forms are not reported; the serial became the Unix time of every write, a
  named one ignored (`soa_serial` `Provider`, Serial not offered); a `PUT` without some members
  reset them to the new zone's values, so every member is resent as read (EdgeCenter keeps the same
  resend, from its spec); the apex NS rrset was replaced whole by `PUT`, also by a set without the
  provider's servers, and served (`Writable`). DS below the apex was taken with or without an NS
  rrset at the name and served (observed the same day). None of this is assumed at EdgeCenter, whose
  capabilities rest on its specification. DS is read and written through the core's `Ds` (decision
  146): four elements, the digest in lower-case hexadecimal, a digest in upper case read the same
  (observed on 2026-12-07).
- `google_cloud`. API `https://dns.googleapis.com/dns/v1/projects/{project}`; settings `project_id`
  (required), `managed_zones` (zone name to managed zone name or ID, an object or its JSON text),
  `ttl`, `change_poll_ms`, `dns_url`, `token_url`; credentials `service_account_key`, the key file
  as an object or its JSON text (`client_email`, `private_key_id`, `private_key`; `type` must be
  `service_account` when present; the key file's `token_uri` is ignored). A JWT (`alg` RS256, `typ`,
  `kid` = `private_key_id`; `iss` = `client_email`, `scope` `ndev.clouddns.readwrite`, `aud` =
  `token_url`, `iat`, `exp` = `iat` + 3300, inside the documented hour; decision 102) signed with
  `aws-lc-rs` (`crypto::Rs256Key`, known-answer test RFC 7515 A.2) is posted as a form to
  `token_url` (default `https://oauth2.googleapis.com/token`, the URL and `aud` of Google's
  service-account page; the documentation's own key-file examples disagree on `token_uri`). The
  token is cached by `expires_in` and sent as a bearer token; a `400` from the token endpoint is
  `Auth` (RFC 6749 section 5.2). Zones: `managedZones.list?dnsName=<zone>.`, only a zone whose
  `visibility` is `public` (or absent without `privateVisibilityConfig`, as lego) and without
  forwarding, peering, reverse-lookup or service-directory configuration; two such zones of one name
  are `Config` (`check` says to set `managed_zones`); a configured managed zone is read with
  `managedZones.get` and verified against its DNS name. The zone is cached by its ID (preferred over
  its name: a recreated zone gets a new ID and a stale entry meets a `404`). Reads:
  `rrsets.list?name=<fqdn>.&type=<T>` (a missing rrset is an empty list; a `404` is the zone, looked
  up again). Writes: one `changes.create` with the rrset JSON exactly as read in `deletions` (no
  normalization, members the model does not carry included) and the new rrset (the read object with
  `rrdatas` replaced, the TTL only when requested) in `additions`; a new rrset is an addition only,
  a delete a deletion only; sent once. The provider checks the precondition for an rrset that exists
  (the deletion must match exactly; documented). That an addition of an rrset that exists is refused
  is assumed (the error messages page lists `alreadyExists` without naming the case); if the service
  applied it as a replacement, an rrset another writer creates between the read and the addition
  would be replaced without an error, and the guarantee would hold only for rrsets that exist at the
  read. No client code can detect that; the ignored test `live_google_cloud_change_semantics`
  decides it. Any refusal is followed by a new read: a changed rrset (exact JSON comparison, since
  the API's deletion match is exact) or a zone under another ID is `Conflict`, which both layers
  repeat once; a delete whose rrset is gone is done. lego's two-change replacement and its
  whole-rrset cleanup are not copied, nor its treatment of a `404` to a change as success. A
  `pending` change is polled with `changes.get` (section 3.7); a look that fails and is not followed
  by another, a change still pending or an unknown status is `Transient`. Errors: the message is
  `error.message` (token endpoint `error_description`), the provider code `error.errors[0].reason`
  (the body shape of google-api-go-client, which lego uses; no Cloud DNS page shows it); `413` (the
  quotas page) is a rate limit like `429`, except that either status with the reason `quotaExceeded`
  (a resource quota, "an impending change would exceed your current quota") is `Rejected` with that
  code and is not repeated. rrdata are presentation format (RFC 1035 section 5, per the discovery
  document): names with the trailing dot, a dotless name or `@` is non-canonical data; TXT is read
  by the strict parser (quoted strings, or one unquoted string as lego writes) and written quoted;
  canonical text with a backslash is not sent, nor TXT rrdata over 1000 characters (counted on the
  text sent). An rrset with `routingPolicy` or `signatureRrdatas` is skipped (`NotPlainRecords`) and
  refused (`Rejected`). TTL 1 to 2147483647 (int32, "positive integer"); default 120 (lego);
  propagation timeout 180 s (lego). `dns_url` and `token_url` receive the access token and the
  signed JWT: they need the same trust as the credentials (section 5.1). `list_zones` needs
  `dns.managedZones.list` on the project even when every zone is in `managed_zones`; `check` uses
  `managedZones.get` for configured zones and `managedZones.list` for the others. SOA (section 3.6,
  from the documentation: "You can modify the record as needed"; not yet run against the live API):
  `get_soa` reads the SOA rrset (every field and the TTL); `update_soa` changes RNAME, the serial,
  REFRESH, RETRY, EXPIRE, MINIMUM and the TTL with one change that deletes the rrset as read and
  adds the new one, so the zone keeps exactly one SOA (`invalidZoneApex`). MNAME is not documented
  as changeable and is not offered; who moves the serial is not documented (`SoaSerial::Unknown`),
  and the rrdata always carries one, as read where the update names none, which the exact deletion
  protects. The apex NS set is not written ("Your NS records must match the name servers for your
  zone").
- `ovh`. Settings `application_key` (sent in `X-Ovh-Application`), `endpoint` (`ovh-eu`, `ovh-ca`,
  `ovh-us`, mapped to the `api.{eu,ca,us}.ovhcloud.com/1.0` hosts of go-ovh, the provider's client;
  the API schema and dns-update still name `eu.api.ovh.com`), `base_url` (overrides `endpoint`, for
  tests), `ttl` and `read_retry_ms` (first pause before a listed record that answered 404 is read
  again, 1 to 60000, default 1000, doubling); credentials `application_secret` (never sent) and
  `consumer_key` (sent in `X-Ovh-Consumer`), both visible ASCII without whitespace. Every request
  but `GET /auth/time` carries `X-Ovh-Timestamp` and
  `X-Ovh-Signature: "$1$" + hex(SHA1(AS+"+"+CK+"+"+METHOD+"+"+URL+"+"+BODY+"+"+TS))`, computed per
  attempt over the exact URL (query included) and body, in a buffer sized up front and wiped. The
  timestamp is the last reading of `/auth/time` plus the time elapsed since, on a monotonic clock;
  the reading is made before the first signed request and again after an hour (the client's choice;
  go-ovh reads once and keeps a wall-clock difference). No documented refusal names the timestamp,
  so none triggers a new reading. The answer is unsigned and trusted: forging it can make requests
  fail or yield future-dated signatures for one exact request each, no secret. SHA-1 comes from
  `aws-lc-rs` (`crypto::sha1`, compiled with `ovh` only). A 403 is `Forbidden`, which at this
  provider can also mean an expired or revoked consumer key (go-ovh README); no documented `class`
  separates the cases. OAuth2 service accounts are not implemented: the provider's guide
  (`www.ovh.com/auth/oauth2/token`) and go-ovh (`auth.eu.ovhcloud.com/oauth2/token`) disagree on the
  token endpoint. The record API stages every change; `POST /domain/zone/{zone}/refresh` publishes
  all staged changes of the zone, including others', and nothing discards them. Assumed without a
  source: the record endpoints report the staged state. The client refreshes at the end of every
  write operation that reached the provider, whatever its outcome (an unchanged result and a
  `PreconditionFailed` included: what the read found may be an earlier operation's change whose
  refresh failed, in any process); one that fails before any request sends none. It also keeps per
  zone, in the client only, the record writes no successful refresh has covered yet (a refresh
  covers only the writes that had ended when it was sent; a write still in flight stays owed); while
  one is owed, every write operation refreshes on every exit and `get_rrset` and `list_rrsets`
  refresh before reading (as nic.ru settles its own staged changes before a read), failing with the
  refresh's error if it fails. A write that ended without a certain outcome stays owed until a
  second refresh succeeds, so the client's next operation in the zone refreshes once more: one the
  transport reported as possibly applied (no answer, a 5xx, a redirect, an answer that cannot be
  read; the same judgment as `Error::maybe_applied`, section 5.3) whose last answer was not a
  success or a 404, and one whose future was dropped in flight. A delete the transport repeated
  after such an attempt is one when its last attempt was refused; a write refused on its only
  attempt costs nothing extra. If the provider applies such a write only after the second refresh,
  no refresh of this client publishes it; the next write operation in the zone does. A dropped
  operation is thus published by the client's next operation in the zone; once the client is gone,
  by the next write operation in the zone in any process, and not by a read elsewhere. A failed
  refresh after a successful operation is its error, prefixed "stored ... but not published" where
  the kind has a text (`RateLimited` has none); nothing is undone. The refresh runs after the name
  lock is released; the writes of one replacement are published together unless another refresh of
  the zone runs between them. Reads list identifiers with `fieldType` and, except at the apex or for
  a name with a backslash, `subDomain` (pattern filters, LIKE and ILIKE; assumed never to leave out
  an exact match), then read each record (N + 1 requests; at the apex every record of the type; at
  most 1000 records, else `Protocol`), and compare type and name exactly. So that a set stays
  readable, a write never makes it larger: a `set_rrset` of more than 1000 records is `InvalidInput`
  before any request (`max_records`), and an `add_txt_value` to a name whose read found 1000 TXT
  records is `InvalidInput` before it writes. At the apex and for a name with a backslash the read
  counts every record of the type in the zone, which this bound on the set does not cover. The
  requests for the records are made four at a time (`READS_AT_ONCE`; decided by the maintainer on
  2026-11-24, decision 88 of section 13.3; before, one after another, N + 1 round trips under the
  name lock). They run inside the operation's own future, not in tasks: they are canceled with it,
  stay under its name lock, and report to the call (section 5.3). Each keeps its timeout, its
  repeats and its handling of a 404; the first that fails ends the read. The new listing a 404 calls
  for is shared: one started after the read was sent serves every record of the read answered 404 by
  then, so records answered 404 together cost one listing, not one each. The sources the client is
  built from state no rate limit of the API, so the number is the client's own. TXT reads and writes
  cover `fieldType` TXT only: records of the types SPF, DKIM and DMARC at a name are not part of its
  TXT rrset, and whether the name servers serve them as TXT is not established. A listed record
  whose read answers 404 is read again (pauses of `read_retry_ms` doubling; Terraform retries such
  reads for a minute) while the listing still holds it, then `Transient`; one the listing no longer
  holds is left out. A 404 is `ZoneNotFound` only when `GET /domain/zone` no longer lists the zone;
  a 404 to an update is `Conflict` when a new read no longer finds the record, else the refusal; a
  404 to a delete follows the per-record rule. The create answer is not read (it may lack the `id`,
  Terraform). Updates send `target` and `ttl`, and `subDomain` when not empty, as read unless they
  change. A record's `ttl` of `0` or `null` reads as no TTL (`ProviderDefaultTtl::Absent`); a record
  created next to such records gets their form (`0`, or no `ttl` member; Terraform sends `0` when
  unset), not the `ttl` setting. The error `class` is the provider code. Lego deletes the record by
  the id it remembered from its create; this client deletes only records that hold the value, found
  by a read. The SOA has its own endpoint (`GET` and `PUT /domain/zone/{zone}/soa`, model
  `domain.zone.Soa`): `get_soa` reads `server` (MNAME, taken as absolute), `serial`, `refresh`,
  `expire` and `nxDomainTtl` (MINIMUM); the model has no RETRY, and `email` (an address whose
  mapping to RNAME is not established) and `ttl` ("Time To Live in seconds", which does not say of
  what) are not read. `update_soa` changes MNAME, the serial, REFRESH, EXPIRE and MINIMUM: the `PUT`
  resends every member as read, `server` in the spelling read (with or without the trailing dot),
  the serial only when named. Whether the endpoint is staged like the records is not documented, so
  the write counts as a write of the zone and is followed by a refresh before the SOA is read again;
  the operation then ends with the refresh of every write operation, which publishes whatever else
  is staged in the zone. From the schema; not yet run against the live API. The apex NS set is not
  written (the record API lists none).
- `porkbun`. Writes (`POST`) carry the keys as `apikey` and `secretapikey`, the first members of the
  JSON body, and no key header: the request schemas of the writes list them as required, the
  description calls the body "the standard method", and lego and dns-update do the same; the delete
  sends the keys only. Reads (`GET`) carry them as the headers `X-API-Key` and `X-Secret-API-Key`,
  which the spec declares on those operations. Every read is `GET /dns/retrieve/{domain}`, the whole
  domain, matched by fully qualified name and type on the client's side, so the client knows whether
  a CNAME or other data is at a name. The calls by name and type (`editByNameType`,
  `deleteByNameType`) act on every record of a name and type and are never used. Refusals are HTTP
  400 with a `code`, carried as the provider code; `INVALID_API_KEYS_001`, `API_KEY_REQUIRED` and
  `INVALID_USER` are `Auth`, `API_ACCESS_DISABLED` (a domain not opted in to API access) and the key
  restrictions are `Forbidden`, `INVALID_DOMAIN` and `DOMAIN_NOT_FOUND` are `ZoneNotFound`,
  `INVALID_INPUT`, `INVALID_TYPE` and `MISSING_PARAMETER` are `InvalidInput`, `RATE_LIMIT_EXCEEDED`
  is a rate limit whatever the status. `DUPLICATE_RECORD` on a create is followed by a read: the
  value found there is `Conflict`, otherwise the refusal is the error. Because the provider compares
  name, type and content, and the priority of MX and SRV is outside the content, a plan that would
  create a record whose content a record of the type at the name has already (or that the plan
  creates twice) is refused with `InvalidInput` before any write. `INVALID_RECORD_ID` on a delete is
  done only when a new read no longer finds the value; on an edit it is `Conflict`. An edit sends
  the whole record (`name`, `type`, `content`, `ttl`, `prio`), new values where they change and the
  read ones otherwise, which is correct under the partial edit of v3.48 and the whole-record edit
  before it; `notes` is left out and so kept. `check` pings with the keys (`credentialsValid` must
  be true) and looks each domain up with `/domain/listAll?domain=`: a domain with `apiAccess` 0 is
  not found (with a detail), one with `notLocal` 1 is found with a warning that writes are stored
  but not published. `list_zones` pages `/domain/listAll` by offset; a page of fewer than 1000
  domains ends it, a repeated page is `Protocol`. TTL from 60 (what the live account stored; the
  documentation calls 600 typical, lego sends 300) to 86400: no maximum is documented, and the live
  API refused 86401 and every larger value tried (observed on 2026-12-06, `porkbun/config.rs`); the
  default `ttl` is 600, and a create always carries a TTL, since without one the provider applies
  the account's minimum. TXT, observed against the live API on 2026-12-07 (probes of plain
  requests): `content` is stored and stated back as sent; content in double quotes is served by
  zone-file rules (several strings, `\"`, `\\`, `\DDD`, raw UTF-8, spaces inside kept); content
  without quotes is served as one string split every 255 octets, a `"` as it is, a backslash an
  escape (`a\b` served `ab`), and spaces at its ends dropped on store. The client writes every value
  as its canonical text (quoted strings of at most 255 octets with `\"`, `\\` and `\DDD`) at both
  levels, reads both forms by those rules, and refuses before any write what was not observed: an
  empty value, a control octet, octets above 0x7E that are not UTF-8 text (`txt_plain_only` is
  false). Observed on 2026-12-07 (the live tests and probes of plain requests): a create of a record
  that exists is refused with `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD` (the
  documentation names `DUPLICATE_RECORD`), which the client confirms by a read like the documented
  code, so that two writers adding one TXT value both succeed; the rate limit is a 503 with the HTML
  page of the provider's proxy and no stated wait (8 requests in about 2 seconds were taken), which
  the client treats as a rate-limit answer; the apex NS set the API lists is not the one the name
  servers serve. The client spaces its requests by `min_request_interval_ms`, 1000 by default: one
  request a second is the only rate observed to hold (three series of 60, on 2026-12-07); 0 turns
  the spacing off. Probes of plain requests on 2026-12-07 and 2026-12-08 settled the rest: the
  client writes SSHFP, HTTPS and SVCB (alias and service mode, `mandatory`, `alpn`, `port`,
  `ipv4hint`), a null MX, an SRV "no service" and CAA with any tag and values with `;`, spaces,
  backslashes and UTF-8; TXT control octets, the octet 0 included, and octets that are not UTF-8 as
  `\DDD`; it reads every TXT form tried as served; a change of only an MX or SRV priority is an edit
  in place; it refuses an MX or NS target that reads as an IPv4 address (the API refused it) and
  takes TTLs from 60 (what the account stored, and its name servers served on 2026-12-08). ALIAS (a
  CNAME to the provider, refused next to other data) stays unwritten. DS is written as `content`
  `<key tag> <algorithm> <digest type> <hex>` at a name with an NS record (observed on 2026-12-09:
  taken, listed as sent, served by every name server); at a name without one the API answers `400`
  with the generic `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, so the client, whose read
  lists every record at the name, refuses such a create with `Error::InvalidInput` before any write.
  TXT records in the kept reading (design section 4.4): `"part one" "part two"` was served as two
  strings and `"a" b "c"` as three (observed on 2026-12-07), so a kept write sends the record's
  canonical text; a kept read takes, in content that starts with a quote, each quoted string and
  each bare word as a string and one over 255 octets in cuts of 255 (a quoted 256 was served as 255
  and 1), and unquoted content as one string in cuts of 255 (300 was served as 255 and 45); `"a""b"`
  is two strings (stored and listed as sent, served as `a`, `b`, 2026-12-09); the empty quoted
  string of `"a" "" "b"` is a string (written, listed and served string by string, and three strings
  of 255 octets, 2026-12-09). An empty quoted string in any other form (first, last, two in a row,
  or with more strings around it) and a bare word over 255 in quoted content read as non-canonical
  data; a record with an empty string in any form but `"a" "" "b"` is refused after the read
  (decision 149 (7)), and so is a set in which a record to be created or changed holds the joined
  value of another record of the set in other strings (such a pair was not tried). The SOA and the
  default NS records are not in the listing and "cannot be edited": not offered.
