# zonewright design: Record value normalization

Part of the [zonewright design](./README.md). Section numbers are those of the whole design.

## 4. Record value normalization

Decision 9: values are zone-file text (RFC 1035 section 5) in one canonical spelling per type, so a
value read from a provider and a value seen on the wire by the inspector are equal as `RecordData`
exactly when they are the same record.

### 4.1 General rules

- Canonical text is ASCII. Fields are separated by exactly one space; there is no leading or
  trailing whitespace, no comment, no parentheses, no `$` directive.
- Parsing accepts any run of spaces and tabs between fields, and leading and trailing whitespace. It
  rejects parentheses, comments and line breaks.
- A field ends at whitespace. In text an application passes in (`RecordData::parse`,
  `RecordData::parse_relative`, a stored `RrSet`), a closing quote is followed by a space, a tab or
  the end of the text; anything else is a syntax error, for a quoted string (`"a""b"`, `"a"b`) and
  for the `key="value"` form of SVCB parameters (`alpn="h2"port=443`) alike (decided by the
  maintainer on 2026-11-24, decision 82 of section 13.3; before, the quote ended the field and the
  text behind it was read as the next one). Canonical text always has the space, so the parser reads
  everything the crate writes.
- A provider's answer is not held to that rule. The parser has two readings, which differ in this
  one point and in nothing else: the strict reading above, and the provider reading, in which a
  closing quote ends its field whatever follows and what follows is the next field, so `"a""b"` is
  two strings and `alpn="h2"port=443` two parameters, as in every release up to 0.2.3 (decision 99
  of section 13.3). The clients parse provider text in the provider reading only, through the
  crate-private `RecordData::parse_provider`, which `RecordData::from_provider` (section 4.9) and
  the TXT dialects (section 4.4) call; nothing public reaches it. Where a section or a comment says
  that a client reads a provider's text "with the strict parser", it is this parser in the provider
  reading.
- Decimal integers are written without sign and without leading zeros. Parsing accepts leading zeros
  and rejects values outside the field's range (`OutOfRange`).
- Hexadecimal data is written lowercase without spaces. Parsing accepts either case and whitespace
  between groups.
- Base64 data (the SVCB `ech` parameter) is written in the standard alphabet with padding, without
  spaces. Parsing does not accept whitespace inside the value.
- The comparison rule: two `RecordData` are equal iff their text is byte-for-byte equal and both are
  canonical or both are not (section 2.2). Two rrsets have the same records iff their sorted,
  deduplicated member lists are equal. There is no type-aware comparison beyond canonicalization, so
  the rule is the same in the crate, in an application's database and in a test.

### 4.2 Domain names inside RDATA

Applies to NS, CNAME, PTR, DNAME, the pseudo-types ALIAS and ANAME, the exchange of MX, the target
of SRV and SVCB/HTTPS, and both names of SOA. These are `TargetName` values (section 2.1), not
`DomainName`: a zone may point at any name DNS can express, and the crate has to carry it and
compare it, whether or not it could be an owner name here.

One rule, used for provider text and for wire data alike:

- A name is a sequence of labels, each 1 to 63 octets, at most 255 octets in wire form, always
  absolute. The root is `.` (SRV "service not available", null MX, SVCB "same as owner").
- Canonical text: labels joined by `.`, with a trailing dot. ASCII letters are lowercased; no other
  octet is changed. Inside a label, the octets `a`–`z`, `0`–`9`, `-`, `_`, `*`, `/` and every other
  printable ASCII octet except those named next are written as themselves; a dot is written `\.` and
  a backslash `\\`; and `"`, `$`, `(`, `)`, `;`, `@`, space and every octet outside 0x21–0x7E are
  written `\DDD` with three decimal digits.
- Parsing text accepts `\DDD` (value at most 255) and `\X` for any other character `X`, in addition
  to literal characters. A `\` followed by one or two digits, or at the end, is `BadEscape`. Text
  with non-ASCII characters is first converted with IDNA to A-labels, since a U-label is a display
  form of an A-label; if that conversion fails the parse fails. The conversion is done label by
  label, and a label that has both a literal non-ASCII character and an escape is `BadEscape`: an
  escape stands for an octet, and IDNA would split the label at an escaped dot and map or reject any
  other escaped octet.
- `RecordData::parse` treats a name without a trailing dot as absolute, because that is how nearly
  every provider API spells an absolute name; `@` is rejected. `RecordData::parse_relative` applies
  zone-file semantics with an origin; clients use it for providers that return names relative to the
  zone.
- From the wire, the labels are taken as they are and lowercased. No valid wire name fails to
  convert, so an unusual target never turns an inspector answer into a failure, and the text built
  from the wire equals the text built from a provider's spelling of the same name.

The earlier record-level implementation lowercased the whole value and stripped trailing dots. That
left relative and absolute spellings unequal and turned the SRV value `0 0 0 .` into text with a
trailing space; both are closed by parsing fields instead of editing strings.

### 4.3 Canonical form per type

| Type                                | Canonical text                                                         | Notes                                                                                                                                                 |
| ----------------------------------- | ---------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| A                                   | `192.0.2.1`                                                            | Four decimal octets. Leading zeros are a syntax error (they read as octal elsewhere)                                                                  |
| AAAA                                | `2001:db8::1`                                                          | RFC 5952: lowercase, longest zero run compressed. IPv4-mapped addresses as `::ffff:192.0.2.1`                                                         |
| NS, CNAME, PTR, DNAME, ALIAS, ANAME | `host.example.org.`                                                    | One name (section 4.2)                                                                                                                                |
| MX                                  | `10 mail.example.org.`                                                 | Preference `u16`, then a name                                                                                                                         |
| SRV                                 | `0 5 443 host.example.org.`                                            | Priority, weight, port (`u16` each), then a name                                                                                                      |
| TXT                                 | `"v=spf1 mx -all"`                                                     | Section 4.4                                                                                                                                           |
| CAA                                 | `0 issue "ca.example.net"`                                             | Section 4.5                                                                                                                                           |
| TLSA                                | `3 1 1 0a1b…`                                                          | Usage, selector, matching type (`u8` each), then hex. At least one data octet                                                                         |
| SSHFP                               | `4 2 0a1b…`                                                            | Algorithm, fingerprint type (`u8` each), then hex                                                                                                     |
| DS                                  | `2371 13 2 1f98…`                                                      | Key tag (`u16`), algorithm, digest type (`u8` each), then hex; at least one digest octet. Section 4.10                                                |
| SVCB, HTTPS                         | `1 . alpn="h2,h3" port=8443`                                           | Section 4.6                                                                                                                                           |
| SOA                                 | `ns1.example.org. admin.example.org. 2026111401 7200 3600 1209600 300` | Two names, then serial and four times (`u32` each). Time-unit suffixes (`1h`) are accepted for the four times, not the serial, and written as seconds |
| any other code                      | `\# 4 0a000001`                                                        | RFC 3597 (section 4.7)                                                                                                                                |

### 4.4 TXT

Model: a TXT record has two readings (section 13.3, decision 138).

- The joined reading, the default of every operation and of every constructor that existed in 0.4:
  the value of a TXT record is one byte string, the concatenation of its character-strings, and
  where the boundaries fall is not part of the value. Provider APIs split, join and re-split long
  values on their own, so for SPF, DKIM, DMARC and the ACME challenge, whose meaning is the joined
  octets, this is the reading that compares equal across providers and against the wire.
- The kept reading, asked for explicitly (`TxtBoundaries::Kept`): the record is its
  character-strings (`CharacterStrings`), each cut where its writer cut it. For records whose
  strings are the meaning, a DNS-SD attribute list (RFC 6763 section 6) or RFC 1464 attributes.
  Offered by a client only where the provider was seen to store, list and serve the strings as
  written (`Capabilities::txt_boundaries`); the inspector compares in it with the strings each
  record was served in (section 8.5, `TxtStrings::strings`).

Canonical text spells the strings exactly as the wire form holds them, and `RecordData::to_wire` of
TXT encodes those strings. Every constructor of the joined reading gives the joined value cut as
below, so the canonical text of every value 0.4 produced is unchanged, and `"ab" "cd"` read by
`RecordData::parse`, `parse_relative` or `from_wire` is still `"abcd"`. A value with other cuts is
made only by `CharacterStrings::to_data`, a kept read or the inspector's kept view; `RrSet::new`
refuses it (`RecordError::KeptStringsInJoinedSet`), a set of the kept reading holds it, and
`Txt::from_data` reads it as its joined value. `CharacterStrings::parse` reads the kept text by the
rules below, without joining and without cutting: a string over 255 octets is `TooLong`.

Canonical text of the joined reading:

- The bytes are cut into chunks of 255 octets; the last chunk holds the remainder. Empty data is one
  empty chunk.
- Each chunk is written between double quotes; chunks are separated by one space.
- Inside the quotes: `"` is written `\"`, `\` is written `\\`, bytes 0x20 to 0x7E are written as
  themselves, every other byte is written `\DDD` with three decimal digits. A multi-byte UTF-8
  character is therefore several `\DDD` groups, and a chunk boundary may fall inside it.

`RecordData::parse(RecordType::TXT, text)` accepts:

- one or more quoted strings separated by whitespace (`"a" "b"`; strings with nothing between them,
  `"a""b"`, are a syntax error by the rule of section 4.1), with the escapes `\DDD` (value at
  most 255) and `\X` for any other character `X`, and raw non-ASCII characters taken as their UTF-8
  bytes; a quoted string longer than 255 octets is accepted and re-chunked;
- or exactly one unquoted token without whitespace, with the same escapes.

It rejects unquoted text that contains whitespace. Zone-file syntax would read `v=spf1 mx -all` as
three character-strings and join them into `v=spf1mx-all`; whoever wrote it meant one string with
spaces. Rejecting the ambiguous form removes the trap. A caller with a plain string uses
`Txt::new("v=spf1 mx -all")?.to_data()`.

In the kept reading a client reads provider text with `RecordData::from_provider_kept`: the strings
the text spells in its dialect (`Presentation` in the provider reading of section 4.1; a `Raw` value
is one string), or non-canonical data where they cannot be read so (a string over 255 octets, which
a client that has seen its provider serve such a string in cuts maps itself).

Provider dialects. Clients do not pass TXT through `RecordData::parse` blindly, because providers
disagree on what the text in their API means. Each client declares one reading rule and one writing
rule from this private set, and the provider table records which:

- `Presentation`: the API carries zone-file text as above. Read with the strict parser in the
  provider reading of section 4.1; write the canonical text.
- `Raw`: the API carries the value itself, unquoted and unescaped. Read the string's bytes as the
  data; write the data as a string. A value that is not valid UTF-8, or that the provider is not
  known to accept unchanged, cannot be written and is `InvalidInput`.
- `Auto` (read only): text that starts with `"` is read as `Presentation`, anything else as `Raw`.
  For APIs observed or documented to return both spellings.

`Presentation` and `Auto` read in the provider reading: a provider's TXT record of quoted strings
with nothing between them (`"a""b"`) is the strings joined, as in every release up to 0.2.3. No
source says which providers return a long value in that spelling, so the rule for an application's
text is not applied to it (decision 99 of section 13.3). Text the parser refuses in both readings,
an unterminated quote or a quoted string next to an unquoted one, is not decoded: the record is
non-canonical data at record level (section 4.9) and a foreign value in the TXT value operations
(section 3.5), which leave it as it is; a read never fails because of it.

Three clients read by a rule of their own, shared by their record level and their TXT value
operations so that both agree on what a record holds: Selectel v2 reads only quoted content, as
`Presentation`, Yandex Cloud reads the master-file strings its documentation names, and Route 53
reads quoted strings with its documented octal escapes, or one unquoted word without whitespace or
backslash (section 11.2). Yandex Cloud's rule takes strings with nothing between them for text whose
meaning is not established, as it did in 0.2.3: that is the client's own rule, not the parser's, and
the provider reading does not change it. Route 53's rule reads such strings joined, as the provider
reading does.

Until a source establishes how a provider treats quotes, backslashes, spaces and non-ASCII bytes in
TXT, its client sets `txt_plain_only` and accepts only `Txt::is_plain` values in the TXT value
operations. Plain values are spelled the same in every dialect apart from the surrounding quotes, so
no client has to guess an escaping rule (hard rule 3).

Gaps of the earlier implementations closed here: no escape handling on read or write (a `\"` inside
a value flipped the quote state; `"` and `\` were written raw), text after the last closing quote
silently dropped, unquoted text with embedded quotes passed through, chunking that could not round
trip values containing quotes, and comparison by string equality of provider text in the paths that
select a value to change.

### 4.5 CAA

`<flags> <tag> "<value>"`:

- flags: `u8` decimal;
- tag: 1 to 255 characters of `[a-z0-9]`, written lowercase; text parsing, wire decoding and the
  typed `Caa::to_data` all accept uppercase and lower-case it (RFC 8659 section 4.1: tags are
  matched case-insensitively), so the three ways to make CAA data give the same value for the same
  tag (decided by the maintainer on 2026-11-24, decision 84 of section 13.3; before, `Caa::to_data`
  refused an uppercase letter). Two `Caa` values compare equal when their tags differ only in case,
  so `from_data(to_data(x))` equals `x`;
- value: always written as one quoted string with the escapes of section 4.4 and no length limit
  other than the RDATA size; parsing accepts a quoted or an unquoted value. The value is not
  case-folded and not interpreted.

### 4.6 SVCB and HTTPS

`<priority> <target> [<param> ...]` (RFC 9460 section 2.1):

- priority `u16`; target a name. Parameters are kept as given in both modes; alias mode (priority 0)
  normally has none.
- Parameters are written in ascending order of their numeric key, each once. Duplicate keys are a
  syntax error.
- Keys are written by name where RFC 9460 defines one (`mandatory`, `alpn`, `no-default-alpn`,
  `port`, `ipv4hint`, `ech`, `ipv6hint`) and as `key<number>` otherwise. Parsing accepts both forms
  for a defined key, and the two spell its value differently: after a name the value is in that
  key's presentation syntax, after `key<number>` it is the parameter's wire-form octets as one
  character-string, whatever the number (RFC 9460 section 2.1: such a value "SHALL be used as its
  wire-format encoding"). `key3=\001\187` is `port=443`, and `key3=443` is refused as a port of
  three octets (decision 104).
- Values: `mandatory` is a comma-separated list of key names in ascending numeric order (text and
  typed input may list them in any order, RFC 9460 section 8, and are sorted); `alpn` is written
  quoted, comma-separated in the given order, with `,` and `\` inside an identifier escaped as RFC
  9460 appendix A.1 prescribes; `no-default-alpn` has no value; `port` is decimal; `ipv4hint` and
  `ipv6hint` are comma-separated addresses in the canonical forms of section 4.3, in the given
  order; `ech` is base64; `key<number>` values are written as one quoted string with the escapes of
  section 4.4.
- Self-consistency (RFC 9460 section 2.4.3) is enforced in service mode (priority not 0): every key
  `mandatory` lists must be the key of a parameter of the record (section 8), and `no-default-alpn`
  needs `alpn` (section 7.1.1). Otherwise the value is a syntax error. The RFC asks zone-file
  implementations to enforce this (SHOULD) and clients to reject such a record (MUST); the crate
  plays both roles. Alias mode is not checked: recipients ignore its parameters (section 2.4.2). The
  check is one function used by text parsing, typed construction and wire decoding, so the three
  paths agree: `Svcb::to_data` and `RecordData::parse` fail, a provider read keeps the provider's
  text as non-canonical data (section 4.9), and `RecordData::from_wire` fails, so the inspector
  reports the answer of that server as failed. Version 0.1.0 accepted such values; a stored `RrSet`
  holding one as canonical text no longer deserializes.

### 4.7 Unknown types

For a type code without a row in section 4.3 the only accepted and the canonical form is the generic
one of RFC 3597 section 5: `\# <length> <hex>`, length in decimal, hex lowercase without spaces,
`\# 0` for empty RDATA.

For a type that has a row, the generic form is accepted on input and converted: the wire data is
decoded and written in the type's own canonical form. So `\# 4 c0000201` for type A is the same
`RecordData` as `192.0.2.1`. The pseudo-types ALIAS and ANAME have no generic form.

A provider that returns its own text for a type the crate has no row for cannot be normalized: the
value is carried as non-canonical data (section 4.9) and will not compare equal to what the
inspector sees for the same record. Adding a row for a type fixes that for the type; it changes the
canonical text of that type's values and is called out in the changelog.

### 4.8 Wire conversion

`RecordData::from_wire` and `to_wire` implement the RDATA formats of the types in section 4.3 (RFC
1035, 3596, 2782, 8659, 6698, 4255, 4034, 9460, 6672). `from_wire` takes uncompressed RDATA; a
compression pointer is a syntax error. Wire data that is malformed for its type is an error and is
not repaired: for SVCB and HTTPS, parameter keys that are not in strictly increasing order (RFC 9460
section 2.2) and a `mandatory` value whose keys are not (section 8; decided by the maintainer on
2026-11-24, decision 83 of section 13.3; before, such a list was accepted and sorted). The generic
form of section 4.7 is wire data in text and is read by the same rules. A reader of wire data treats
such a record as any other it cannot decode: the inspector reports the answer of that server as
`Failed` (section 8.5), and the RFC 2136 client lists the record as non-canonical data in the
generic form. TXT wire data is the character-strings in order; `from_wire` concatenates them and
`to_wire` emits 255-octet chunks. Pseudo-types have no wire form.

The inspector converts answers through the same typed constructors (section 8.5), so there is one
definition of each canonical form.

### 4.9 Non-canonical data

A client reads provider text with a private constructor that first tries the strict parser in the
provider reading of section 4.1 (with the provider's TXT dialect and name convention). If that
fails, the value is kept as the provider's text, trimmed of surrounding whitespace, and marked
non-canonical. A client may also keep text the strict parser accepts as non-canonical where the
provider's reading of it is not established (a name without the trailing dot inside a value, text
with a backslash); such a value stays non-canonical through a storage round trip.

- `is_canonical()` is false; `to_wire` and the typed `from_data` fail with `NotCanonical`.
- It still compares by text and the canonical flag (section 2.2), so an application sees it as a
  distinct value, never equal to a canonical value of the same text, and a listing never fails
  because of one odd record.
- A write accepts a non-canonical member only when the rrset currently at the provider, as read at
  the start of the write, contains a record with exactly that text; the record is then left as it
  is. Otherwise the write is `InvalidInput`. In practice an application can write back a set it
  listed, with members added or removed, also after storing it (section 2.2); it cannot introduce a
  record through non-canonical data. This is the validation that section 3.1 says happens after the
  read.

### 4.10 DS

`<key tag> <algorithm> <digest type> <digest>` (RFC 4034 section 5.3), added in 0.5.0 (decision
146):

- key tag `u16`, algorithm and digest type `u8`, all decimal by the rules of section 4.1. RFC 4034
  section 5.3 also allows the algorithm as a mnemonic (appendix A.1); the parser does not read one,
  because the mnemonics are a registry of their own that the crate would have to carry and keep, and
  no source shows a provider spelling the algorithm so. Provider text with a mnemonic is
  non-canonical data (section 4.9).
- digest: hex, written lowercase without spaces, as for TLSA and SSHFP; parsing accepts either case
  and whitespace between groups, which RFC 4034 section 5.3 allows and its example in section 5.4
  uses. At least one octet; an empty digest is a syntax error in text, wire data and `Ds::to_data`
  alike, as an empty TLSA association or SSHFP fingerprint is.
- The digest's length is not checked against the digest type (20 octets for SHA-1, 32 for SHA-256,
  48 for SHA-384), as `Tlsa` and `Sshfp` do not check theirs: a type registered later, or a private
  one, would otherwise make a served record unreadable, and the check is a validator's, not a
  carrier's.

Before 0.5.0, DS had no row and its only canonical form was the generic one of section 4.7. The
canonical text of every DS value changes from `\# <length> <hex>` to the form above; the generic
form is still accepted on input and converted (section 4.7), so stored values and expectations in
the generic form still parse, and compare equal to a value read after the change once they are
parsed again.

Where a DS rrset lives is a rule of the record layer and the inspector, not of the value: it is data
of the parent zone, at the name of a delegation (RFC 4034 section 5). `set_rrset` of a DS rrset at
the zone apex is `InvalidInput` (section 3.4), and the inspector asks a DS question at the servers
of the parent zone (section 8.13).
