//! Record-level operations: the `WholeSet` shape of the record layer (`crate::rrsets`) over the
//! rrset primitives of `rrset.rs`, the listing of a zone, and the mapping between the API's
//! `content` text and `RecordData`.
//!
//! The native unit is the rrset, written whole by one create or update without a condition the
//! provider checks, hence `Preconditions::ReadThenWrite` and `atomic_rrset_write`. The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the member list; this file turns members into the API's records and back.
//!
//! # Content per type
//!
//! The OpenAPI document describes `content` only as "the content of the DNS record" (schema
//! `Records`). The per-type form is taken from the provider's own Terraform provider
//! documentation for the `selectel_domains_rrset_v2` resource (`docs/resources/
//! domains_rrset_v2.md` in `github.com/selectel/terraform-provider-selectel`, read at commit
//! `0274bf2`, 2026-09-30; "Terraform docs" below), which gives an example and a template for
//! each type it lists:
//!
//! | Type  | Terraform docs template and example                                   |
//! | ----- | --------------------------------------------------------------------- |
//! | A     | `<ipv4_address>`: `127.0.0.1`                                         |
//! | AAAA  | `<ipv6_address>`: `2400:cb00:2049:1::a29f:1804`                       |
//! | TXT   | `<text>`, "any text wrapped in `\"`": `"hello, world!"`               |
//! | CNAME | `<target>` "with a dot at the end": `origin.com.`                     |
//! | ALIAS | `<target>`: `origin.com.`                                             |
//! | NS    | `<name_server>`: `a.ns.selectel.ru.`                                  |
//! | MX    | `<priority> <host>`: `10 mail.example.org.`                           |
//! | SRV   | `<priority> <weight> <port> <target>`: `10 20 30 example.org.`        |
//! | SSHFP | `<algorithm> <fingerprint_type> <fingerprint>` (hex): `1 1 7491…0b49` |
//! | CAA   | `<flag> <tag> <value>`, value "wrapped in `\"`": `128 issue "…"`      |
//!
//! Every one of these is the type's presentation format (RFC 1035 section 5) with absolute names,
//! which is what the canonical text of design section 4.3 is. So a value is written as its
//! canonical text and read with `RecordData::from_provider`, held to the stated format: names
//! "with a dot at the end" and TXT "wrapped in `\"`".
//!
//! # What the live API does with content
//!
//! Observed against the live API of Selectel on 2026-12-06 (creates and updates of rrsets under
//! a label of the test's own, each answer kept; then the listing of the zone; then questions to
//! the zone's four authoritative name servers):
//!
//! - TXT content must be quoted. `hello`, `two words` and unquoted UTF-8 text are refused with
//!   `422` (`Not in expected format (parsed as '"hello"')`; `Data field in DNS should start with
//!   quote (") at position 0 of 'two words'`). Accepted, listed back byte for byte and served as
//!   the octets the text denotes: `"hello"`; `"a" "b"` (served as two strings); `"in\"ner"`;
//!   `"back\\slash"`; `"caf\195\169"` (served as the two octets); `"v=DKIM1; k=rsa; p=abc"`;
//!   and raw UTF-8 inside quotes, which the listing returns as raw UTF-8 and the name servers
//!   serve as its UTF-8 octets.
//! - One quoted string of 300 octets is accepted by a create and by an update, listed back as
//!   one string and served as two strings of 255 and 45 octets. The split form `"<255>" "<45>"`
//!   is accepted, listed as written and served the same.
//! - Two records with equal content in one `records` list are refused with `422` (`Duplicate
//!   record in RRset <name> IN TXT with content ...`), by a create and by an update; nothing is
//!   written. The same holds for two equal A records.
//! - A name without the trailing dot inside a value is refused with `422`: CNAME
//!   `target.example.net` and `www` (`Not in expected format (parsed as 'www.')`), MX
//!   `10 mx.example.net`, and NS, SRV and DNAME values alike. With the dot the value is
//!   accepted, listed as written and served absolute (CNAME, MX, SRV, DNAME, SVCB and HTTPS
//!   targets).
//! - DNAME `target.example.net.` is accepted, listed and served, and so are ALIAS and SSHFP
//!   values in their canonical text. HTTPS and SVCB content is taken only in the API's own
//!   spelling, which a refusal states (`Not in expected format (parsed as '1 . alpn=h2')` for
//!   `1 . alpn="h2"`); [`svcb_content`] has every value sent and its answer.
//! - CAA `0 issue "letsencrypt.org"`, `0 issue "ca.example.net; policy=ev"`,
//!   `128 issuewild ";"` and `0 issue "ca.example.net; account=\"x\""` are accepted, listed as
//!   written and served.
//! - TXT `""` is accepted and served as one empty string. `"a""b"` is refused with `422`
//!   (`parsed as '"a" "b"'`). An rrset of the two records `"ab"` and `"a" "b"` is accepted and
//!   both are served: the API compares the text of contents, not their value, so one rrset can
//!   hold one value twice.
//! - TLSA is refused with `400`; the message lists the accepted types: A, AAAA, ALIAS, CAA,
//!   CNAME, DNAME, HTTPS, MX, NS, SOA, SRV, SVCB, SSHFP, TXT.
//!
//! Observed against the live API of Selectel on 2026-12-07 (a probe of plain requests under a
//! label of its own, the listing, the zone's four name servers; and `live_selectel_v2_assumptions`,
//! which wrote every type the client writes through the client):
//!
//! - TXT `" lead and trail "`, `"two  spaces"`, `";"`, `"a;b"` and `"   "` are accepted,
//!   listed byte for byte and served as the octets inside the quotes.
//! - Names inside values keep the case they were sent in: `10 MX.Example.NET.` and the CNAME
//!   `Target.Example.NET.` are listed and served so. AAAA content is stated in its compressed
//!   lower-case form (`2001:DB8:0:0:0:0:0:1` is listed as `2001:db8::1`), and SSHFP hex in lower
//!   case. Canonical data has names and hex in lower case (design section 4.3), so a value
//!   another writer sent in upper case reads equal to the same value the client writes.
//! - The order of the records of an rrset is not kept: the answer to a create states them in one
//!   order, the listing in another, the name servers in a third. The client compares rrsets as
//!   sets.
//! - A wildcard owner (`*.<label>`) and a name two labels below the label are stated absolute,
//!   and the listing's `name` filter finds each by the name the client sends. A target at the
//!   zone itself (CNAME, DNAME, MX, NS, SRV, ALIAS, HTTPS) is stated as the zone's name with
//!   the dot, never as `@`.
//! - An ALIAS rrset is served as the addresses of its target: at a name in the zone with an A
//!   set, that A set; at the zone itself, the zone's A set with the zone's TTL. An NS rrset
//!   below the zone is answered as a delegation.
//!
//! What the client does with that:
//!
//! - TXT. Canonical TXT text is quoted 255-octet chunks with `\"`, `\\` and `\DDD` escapes
//!   (design section 4.4), each of which the API was observed to accept and to serve as the
//!   octets it denotes, so every TXT value is written as its canonical text, at record level and
//!   by the TXT value operations (`txt.rs`). Reading goes by [`read_txt`]: content of quoted
//!   strings is decoded, several strings joined, so another writer's single string longer than
//!   255 octets and raw UTF-8 inside quotes compare equal to the value the client would write
//!   split and with `\DDD` escapes.
//! - Names. A value with a name is written with the trailing dot, the only form the API takes.
//!   A name without the dot in a listing was not observed (the API refuses to store one); should
//!   another interface of the provider produce one, it is kept as non-canonical data (design
//!   section 4.9), as is unquoted TXT text: it never compares equal to an absolute name or to a
//!   quoted value, and a `set_rrset` that asks for one replaces it rather than answering
//!   `Unchanged`.
//! - HTTPS and SVCB ([`svcb_content`]). The API takes these two types only in its own spelling:
//!   parameters in key order, the `alpn` value unquoted (canonical text quotes it), the `ech`
//!   and `keyNNNNN` values quoted. The client writes that spelling, and only for values whose
//!   spelling the API was observed to accept; [`svcb_content`] lists the forms and says which
//!   of them the API first stated in a refusal (`no-default-alpn`, `ech`, `keyNNNNN`) and then
//!   accepted from the client. Every other value is not sent
//!   ([`RrsetBase::can_send`] is false, `Error::InvalidInput`): an `alpn` identifier with a
//!   character other than a letter, a digit, `/`, `.` and `-`, a `keyNNNNN` value of anything
//!   but letters, digits, `-` and spaces, and parameters in alias mode, which the API refuses.
//!   An rrset that already holds such a record keeps it, written back exactly as the API
//!   returned it (design section 11.2).
//! - CAA. Canonical CAA text has the value quoted, with the escapes of TXT content; the API
//!   accepted and served a value with `\"` inside, so every CAA value is written as its
//!   canonical text.
//! - Escapes in names. Observed against the live API of Selectel on 2026-12-08 (a probe of
//!   plain requests): a CNAME target with an escaped dot in a label, `a\.b.example.net.`, is
//!   accepted, listed as sent and served; an owner name with such a label is refused with 400,
//!   "Spaces are not allowed in DNS names". So a CNAME target whose only escapes are `\.` is
//!   written as its canonical text; an owner name with an escape cannot be asked for, since
//!   `DomainName` does not take one. Any other value with an escape in a name is not sent unless
//!   the rrset already holds a record with it, as above.
//! - Types. SOA is read-only: "created automatically ... cannot be edited or deleted"
//!   (<https://docs.selectel.ru/en/networks-services/dns/records/add-record/>); its content form
//!   is not documented, which is harmless for a type that is only read: text the parser refuses
//!   is carried as non-canonical data (`get_soa`, `soa.rs`, reads the form seen live). TLSA is
//!   not accepted by the API.
//! - Equal contents. The record layer never asks for one value twice and keeps a record it does
//!   not replace exactly as read, so the client does not send two equal contents. An rrset in
//!   which another writer stored one value in two spellings reads as that value once
//!   (`RrSet` holds a value once); a write that keeps the value writes both records back as
//!   read, and one that drops it drops both, as does the removal of the value by the TXT value
//!   operations.
//!
//! The NS rrset at the apex is created with the zone and "cannot be edited or deleted" (same
//! page; the Terraform docs say NS records can be managed "only for a subdomain"); the record
//! layer refuses writes to it before any request (`ApexNs::NotWritable`).
//!
//! # TXT records in the kept reading
//!
//! The client offers TXT records as their character-strings (`TxtBoundaries::Kept`, design
//! section 2.6), on what the live API was seen to do with them (the observations above, of
//! 2026-12-06 and 2026-12-08): content of several quoted strings is listed byte for byte as
//! written and served as those strings (`"a" "b"` as two, `"<255>" "<45>"` as written); `""` is
//! served as one empty string; one quoted string of 300 octets is listed as one string and
//! served as strings of 255 and 45 octets.
//!
//! Observed against the live API of Selectel on 2026-12-09 (a probe of plain requests: each form
//! created as the content of a TXT rrset at a name of its own, read by its identifier, listed,
//! and asked at the four name servers of the zone): `"a" "" "b"`, `"" "x"`, one string of 255
//! octets alone, `"<255>" "<255>" "x"` and `"a " "b"` (a space at the end of a string) were each
//! taken (`200`), read and listed byte for byte as sent, and served string for string by every
//! server. Nothing was refused and nothing was listed or served otherwise.
//!
//! - Reading ([`read_content_with`]): content is read in the provider reading with its strings
//!   kept; a listed string longer than 255 octets (another writer's, or one written before) reads
//!   as its cuts of 255 octets, as the name servers were seen to serve it. Unquoted content, and
//!   strings of a form not seen at the API ([`kept_form_seen`]), are non-canonical data, since
//!   how the name servers serve them was not seen.
//! - Writing: canonical text of the kept reading is quoted strings separated by one space (the
//!   API refuses two spaces between strings, observed on 2026-12-08, and `"a""b"`, observed on
//!   2026-12-06), so it is sent as it is, each string as written: strings that are not empty, of
//!   255 octets alone or in a row, a space at the end of a string, and the two forms with an
//!   empty string seen on 2026-12-09, `"" "x"` and `"a" "" "b"`. Every other form with an empty
//!   string beside others (last, two in a row, or with more strings around it, such as
//!   `"" "a" "b"` or `"a" "" "b" "" "c"`) was not seen and is not sent ([`kept_form_seen`];
//!   decision 149 (7)). An rrset that holds such a record already keeps it, written back exactly
//!   as read.
//!
//! # Disabled records and attributes the model does not carry
//!
//! A disabled record (`Records.disabled`) is not published (design section 3.4): it is not part
//! of the rrset as read, a write keeps it disabled and in place, a requested value that a
//! disabled record holds enables that record instead of adding a duplicate, and a delete of an
//! rrset that has disabled records writes them back alone instead of deleting the rrset. The
//! rrset's `comment` and `managed_by` travel back unchanged on every update, and `managed_by`
//! also on a delete, which removes a managed rrset like any other (`rrset.rs`). A new rrset gets
//! neither.

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::provider::ZoneListing;
use crate::record::{
    CharacterStrings, RecordData, RecordType, RrsetTtl, SvcParam, Svcb, Txt, TxtBoundaries,
    TxtDialect,
};
use crate::redact::Detail;
use crate::rrsets::{self, Current, Found, Listing, Member, RrsetBase, SetTtl, Stored, WholeSet};

use super::api::{Record, Rrset};
use super::client::SelectelV2;

/// Most records of one rrset.
// Source: the OpenAPI, `RRSetCreateForm` and `RRSetUpdateForm` (`records`: 1 to 100 items).
pub(super) const MAX_RECORDS: usize = 100;

/// The value of TXT content, the one rule both levels read TXT by: the record level here
/// ([`read_content`]) and the TXT value operations (`txt.rs`). Content "wrapped in `\"`", one
/// quoted string or several separated by whitespace, is read by the presentation parser in the
/// provider reading (design section 4.4): escapes resolved, raw UTF-8 taken as its octets,
/// several strings joined, a string longer than 255 octets taken whole. Anything else is `None`:
/// unquoted text, text mixing quoted and unquoted parts, an unterminated quote. The API refuses
/// to store such content, so what it would mean in a listing is not known; the record level
/// reports it as non-canonical data and the TXT value operations never take it for a value of
/// theirs: an add puts the value next to it, a remove answers `NotPresent`.
// Source: Terraform docs (module documentation): TXT "Any text wrapped in `\"`".
// Observed against the live API of Selectel on 2026-12-06 (creates of TXT rrsets, the listing,
// and the answers of the zone's name servers): unquoted content is refused with 422; the
// listing returns quoted content byte for byte as written, including `\"`, `\\`, `\DDD`, raw
// UTF-8, several strings and one string of 300 octets, and the name servers serve the octets
// this function reads from it (the 300-octet string as strings of 255 and 45 octets).
pub(super) fn read_txt(content: &str) -> Option<Txt> {
    if !content.trim_start().starts_with('"') {
        return None;
    }
    TxtDialect::Presentation.read(content)
}

/// A value as the API returned it, held to the form the API accepts (see the module
/// documentation): TXT content by [`read_txt`], and a value with a name that lacks the trailing
/// dot (one that reads differently relative to `zone` than absolute) is non-canonical data.
// Source: Terraform docs (module documentation): CNAME, ALIAS and SRV targets and MX hosts
// "with a dot at the end"; TXT "Any text wrapped in `\"`".
// Observed against the live API of Selectel on 2026-12-06 (creates of CNAME and MX rrsets): a
// name without the trailing dot is refused with 422, "Not in expected format (parsed as
// '<the same with a dot>')", for `target.example.net`, `www` and `10 mx.example.net`; with the
// dot the value is listed as written. A name without the dot was therefore not seen in a
// listing, and whether another interface of the provider can store one is not known: one found
// is not given a meaning here.
pub(super) fn read_content(zone: &DomainName, rtype: RecordType, content: &str) -> RecordData {
    if rtype == RecordType::TXT {
        return read_txt(content)
            .and_then(|value| value.to_data().ok())
            .unwrap_or_else(|| RecordData::non_canonical(content));
    }
    let absolute = RecordData::from_provider(rtype, content, None, TxtDialect::Presentation);
    // A dotless name (or `@`) is the only text the two readings take differently.
    if absolute.is_canonical()
        && RecordData::parse_provider(rtype, content, Some(zone))
            .ok()
            .as_ref()
            != Some(&absolute)
    {
        return RecordData::non_canonical(content);
    }
    absolute
}

/// A value as the API returned it, in the TXT reading `txt`: [`read_content`] in the joined
/// reading and for every type but TXT; TXT content in the kept reading by [`read_txt_kept`].
pub(super) fn read_content_with(
    zone: &DomainName,
    rtype: RecordType,
    content: &str,
    txt: TxtBoundaries,
) -> RecordData {
    if rtype == RecordType::TXT && txt == TxtBoundaries::Kept {
        return read_txt_kept(content);
    }
    read_content(zone, rtype, content)
}

/// TXT content in the kept reading (module documentation, "TXT records in the kept reading"):
/// quoted strings in the provider reading, each kept; a string longer than 255 octets as its
/// cuts of 255 octets. Unquoted content, content the provider reading refuses, and strings of a
/// form not seen at the API ([`kept_form_seen`]) are non-canonical data.
// Observed against the live API of Selectel on 2026-12-06 (creates of TXT rrsets, the listing,
// and the answers of the zone's name servers): `"a" "b"` listed byte for byte and served as two
// strings; one quoted string of 300 octets listed as one string and served as two strings of
// 255 and 45 octets; `"<255>" "<45>"` listed and served as written; `""` served as one empty
// string. Observed against the live API of Selectel on 2026-12-09 (a probe of plain requests,
// the same steps): `"a" "" "b"`, `"" "x"`, `"<255>"` alone, `"<255>" "<255>" "x"` and `"a " "b"`
// were each listed byte for byte and served string for string, so an empty string in those two
// forms is read as one empty string; an empty string in any other form was not seen served.
pub(super) fn read_txt_kept(content: &str) -> RecordData {
    if !content.trim_start().starts_with('"') {
        return RecordData::non_canonical(content);
    }
    let read =
        RecordData::from_provider_kept(RecordType::TXT, content, None, TxtDialect::Presentation);
    let read = if read.is_canonical() {
        read
    } else {
        served_cuts(content)
            .and_then(|strings| strings.to_data().ok())
            .unwrap_or(read)
    };
    if read.is_canonical() && !kept_form_seen(RecordType::TXT, &read) {
        return RecordData::non_canonical(content);
    }
    read
}

/// The strings the name servers serve for quoted content whose strings may be longer than 255
/// octets: each string decoded in the provider reading and cut into strings of 255 octets (an
/// empty string stays one empty string). `None` for content that is not quoted strings
/// separated by whitespace or by nothing.
fn served_cuts(content: &str) -> Option<CharacterStrings> {
    let mut strings: Vec<Vec<u8>> = Vec::new();
    let mut rest = content.trim();
    while !rest.is_empty() {
        let end = closing_quote(rest)?;
        let (quoted, tail) = rest.split_at(end + 1);
        let value = TxtDialect::Presentation.read(quoted)?;
        if value.as_bytes().is_empty() {
            strings.push(Vec::new());
        }
        strings.extend(value.as_bytes().chunks(255).map(<[u8]>::to_vec));
        rest = tail.trim_start();
    }
    CharacterStrings::new(strings).ok()
}

/// The position of the quote that closes the quoted string `text` starts with; `None` when it
/// does not start with one or the string is not closed. A backslash escapes the next character.
fn closing_quote(text: &str) -> Option<usize> {
    let mut chars = text.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next()?;
            }
            '"' => return Some(at),
            _ => {}
        }
    }
    None
}

/// A TXT value of the kept reading is sent, and read as canonical, only in a form seen at the
/// API (module documentation, "TXT records in the kept reading"; decision 149 (7)): strings that
/// are not empty, or one of the two forms seen with an empty string beside others, `"" "x"` and
/// `"a" "" "b"`. One empty string alone is the joined reading's form of the empty value and
/// passes, and so does every other type and the joined reading (whose canonical form never has
/// an empty string beside others).
fn kept_form_seen(rtype: RecordType, data: &RecordData) -> bool {
    if rtype != RecordType::TXT {
        return true;
    }
    CharacterStrings::from_data(data).is_ok_and(|kept| match kept.strings() {
        [_] => true,
        [empty, x] if empty.is_empty() => !x.is_empty(),
        [a, empty, b] if empty.is_empty() => !a.is_empty() && !b.is_empty(),
        strings => strings.iter().all(|string| !string.is_empty()),
    })
}

/// The API's text for a value of type `rtype`, or `None` when the client cannot send it (see
/// the module documentation): non-canonical data; an HTTPS or SVCB value outside the forms of
/// [`svcb_content`]; and, for every type but TXT and CAA, canonical text with a backslash
/// escape, which only a name with an unusual label has, but a CNAME target whose escapes are
/// all `\.`.
// Observed against the live API of Selectel on 2026-12-06 (creates of TXT and CAA rrsets, then
// the listing and the name servers): canonical TXT text with `\"`, `\\` and `\DDD` is accepted,
// listed back unchanged and served as the octets it denotes, and so is the CAA value
// `0 issue "ca.example.net; account=\"x\""`.
// Observed against the live API of Selectel on 2026-12-07 (`live_selectel_v2_assumptions`, the
// runs that passed): the CAA value `0 issue "ca.example.net; x=back\\slash-caf\195\169"`,
// written as in TXT content, was accepted, read back equal and served by every name server. No
// name with an escape was sent.
pub(super) fn write_content(rtype: RecordType, data: &RecordData) -> Option<String> {
    if !data.is_canonical() {
        return None;
    }
    if rtype == RecordType::TXT || rtype == RecordType::CAA {
        return Some(data.as_str().to_owned());
    }
    if rtype == RecordType::HTTPS || rtype == RecordType::SVCB {
        return svcb_content(data);
    }
    let text = data.as_str();
    if rtype == RecordType::CNAME && only_escaped_dots(text) {
        return Some(text.to_owned());
    }
    (!text.contains('\\')).then(|| text.to_owned())
}

/// True when every backslash in `text` escapes a dot (`\.`), the one escape inside a name the
/// API was seen to take (a CNAME target, observed on 2026-12-08; see the module documentation).
fn only_escaped_dots(text: &str) -> bool {
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.next() != Some('.') {
            return false;
        }
    }
    true
}

/// HTTPS or SVCB data in the API's spelling, or `None` for a value whose spelling at the API
/// is not known. The spelling is `<priority> <target>` and, in service mode, the parameters in
/// ascending key order, as canonical data has them:
///
/// | Parameter         | Written as                                              |
/// | ----------------- | ------------------------------------------------------- |
/// | `mandatory`       | `mandatory=<key>,<key>`, by name or as `keyNNNNN`       |
/// | `alpn`            | `alpn=<id>,<id>`, unquoted                              |
/// | `no-default-alpn` | `no-default-alpn`                                       |
/// | `port`            | `port=<number>`                                         |
/// | `ipv4hint`        | `ipv4hint=<address>,<address>`                          |
/// | `ech`             | `ech="<base64>"`, quoted                                |
/// | `ipv6hint`        | `ipv6hint=<address>,<address>`                          |
/// | `keyNNNNN`        | `keyNNNNN="<value>"`, quoted                            |
///
/// An `alpn` identifier is written when it is made of ASCII letters, digits, `/`, `.` and `-`,
/// and a `keyNNNNN` value when it is made of ASCII letters, digits, `-` and spaces.
///
/// Not written: an `alpn` identifier or a `keyNNNNN` value with any other octet, a name with an
/// escaped label, and parameters in alias mode, which the API refuses.
// Observed against the live API of Selectel on 2026-12-06 (creates of HTTPS and SVCB rrsets in
// two probes and one run of the live tests, the listing, and the zone's name servers). Accepted
// and listed as sent: `1 svc.example.net. alpn=h2,h3 port=8443 ipv4hint=192.0.2.1`,
// `1 svc.example.net. port=443`, `1 svc.example.net.`, `2 svc.example.net.`,
// `0 alias.example.net.` (both types), `1 . alpn=h2`, `1 . ipv6hint=2001:db8::1`,
// `1 . ipv4hint=192.0.2.1,192.0.2.2`, `1 . mandatory=alpn alpn=h2`, `1 . alpn=http/1.1,h2`.
// Refused with 422, "Not in expected format (parsed as '<the API's spelling>')":
// `1 . alpn="h2"` (parsed as `1 . alpn=h2`), `1 . port=443 alpn=h2` (`1 . alpn=h2 port=443`),
// `1 . no-default-alpn alpn=h2` (`1 . alpn=h2 no-default-alpn`), `1 . ech=<base64>`
// (`1 . ech="<base64>"`) and `1 . key65000=abc` (`1 . key65000="abc"`). So the API takes
// exactly its own spelling: parameters in key order, `ech` and `keyNNNNN` values quoted, the
// others not.
//
// Three forms were first written on the strength of the spelling the API stated in such a
// refusal: `no-default-alpn` after `alpn`, the quoted `ech` value and the quoted `keyNNNNN`
// value. Observed against the live API of Selectel on 2026-12-06 (`live_selectel_v2_assumptions`,
// the run that passed): `1 . alpn=h2 no-default-alpn`, `1 . ech="<base64>"` and
// `1 . key65000="abc"` sent by the client were accepted, read back and served by every name
// server, as the spellings the API stated for `"hello"`, for names with the trailing dot and for
// `1 . alpn=h2` were each accepted when sent.
// Observed against the live API of Selectel on 2026-12-07 (`live_selectel_v2_assumptions`, the
// runs that passed): `1 . mandatory=alpn,port alpn=h2 port=443`,
// `2 . ipv6hint=2001:db8::1,2001:db8::2` and `2 . key65001="zw9Live"` sent by the client were
// accepted, read back and served.
// Observed against the live API of Selectel on 2026-12-08 (a probe of plain requests, the
// listing and the zone's four name servers): `1 . alpn=h3-29`, `1 . alpn=h3-29,h2`,
// `1 . key65000="a-b"`, `1 . key65000="a b"` and `1 . mandatory=key65000 key65000="x"` are
// accepted, listed as sent and served (`alpn="h3-29"`, `key65000="a b"`); `1 . alpn="h3-29"` is
// refused with 422, "parsed as '1 . alpn=h3-29'", and the order `key65000=... mandatory=...`
// with "parsed as '1 . mandatory=key65000 key65000=\"x\"'". Parameters in alias mode are refused
// with 422 (`0 alias.example.net. port=443` with the text "' port=443'", and an HTTPS one
// alike), so the client does not send them. Other octets in an `alpn` identifier or a
// `keyNNNNN` value were not sent.
fn svcb_content(data: &RecordData) -> Option<String> {
    let svcb = Svcb::from_data(data).ok()?;
    let target = svcb.target.to_string();
    if target.contains('\\') || (svcb.priority == 0 && !svcb.params.is_empty()) {
        return None;
    }
    let mut out = format!("{} {target}", svcb.priority);
    for param in &svcb.params {
        out.push(' ');
        match param {
            SvcParam::Mandatory(keys) => {
                let names: Vec<String> = keys
                    .iter()
                    .map(|&key| {
                        svc_key_name(key).map_or_else(|| format!("key{key}"), str::to_owned)
                    })
                    .collect();
                out.push_str("mandatory=");
                out.push_str(&names.join(","));
            }
            SvcParam::Alpn(ids) => {
                let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'/' | b'.' | b'-');
                let ids = ids
                    .iter()
                    .map(|id| {
                        (!id.is_empty() && id.iter().all(plain))
                            .then(|| std::str::from_utf8(id).ok())
                            .flatten()
                    })
                    .collect::<Option<Vec<&str>>>()?;
                out.push_str("alpn=");
                out.push_str(&ids.join(","));
            }
            SvcParam::NoDefaultAlpn => out.push_str("no-default-alpn"),
            SvcParam::Port(port) => out.push_str(&format!("port={port}")),
            SvcParam::Ipv4Hint(addresses) => {
                let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                out.push_str("ipv4hint=");
                out.push_str(&list.join(","));
            }
            SvcParam::Ech(_) => {
                // Canonical text has the base64 value unquoted, without characters that would
                // need an escape.
                let value = canonical_param(data, "ech=")?;
                out.push_str(&format!("ech=\"{value}\""));
            }
            SvcParam::Ipv6Hint(addresses) => {
                let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                out.push_str("ipv6hint=");
                out.push_str(&list.join(","));
            }
            SvcParam::Other { key, value } => {
                let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(*b, b'-' | b' ');
                if value.is_empty() || !value.iter().all(plain) {
                    return None;
                }
                let value = std::str::from_utf8(value).ok()?;
                out.push_str(&format!("key{key}=\"{value}\""));
            }
        }
    }
    Some(out)
}

/// The name of a key of RFC 9460 as `mandatory` lists it, or `None` for a key without a name.
// Source: RFC 9460 section 14.3.2 (the initial contents of the SvcParamKeys registry).
fn svc_key_name(key: u16) -> Option<&'static str> {
    Some(match key {
        1 => "alpn",
        2 => "no-default-alpn",
        3 => "port",
        4 => "ipv4hint",
        5 => "ech",
        6 => "ipv6hint",
        _ => return None,
    })
}

/// The value of the parameter that canonical `data` writes as `<prefix><value>`, when it is
/// unquoted base64 text.
fn canonical_param<'a>(data: &'a RecordData, prefix: &str) -> Option<&'a str> {
    data.as_str()
        .split(' ')
        .find_map(|field| field.strip_prefix(prefix))
        .filter(|value| {
            !value.is_empty()
                && value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
}

impl RrsetBase for SelectelV2 {
    fn provider(&self) -> ProviderId {
        ProviderId::SelectelV2
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn max_records(&self) -> Option<usize> {
        Some(MAX_RECORDS)
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        kept_form_seen(rtype, data) && write_content(rtype, data).is_some()
    }
}

/// The record layer's view of an rrset the API returned, read in the TXT reading `txt`.
fn found(
    zone: &DomainName,
    rtype: RecordType,
    rrset: Rrset,
    txt: TxtBoundaries,
) -> Found<Record, Rrset> {
    let records = rrset
        .records
        .iter()
        .map(|record| Stored {
            data: read_content_with(zone, rtype, &record.content, txt),
            enabled: !record.disabled,
            ttl: None,
            handle: record.clone(),
        })
        .collect();
    Found {
        records,
        ttl: RrsetTtl::from_secs(rrset.ttl).ok(),
        snapshot: rrset,
    }
}

/// The TTL a write sends, `setting` being the client's `ttl`. An existing rrset whose TTL the
/// read could not state as an `RrsetTtl` (a value above 2^31 - 1) gets the value the API stated
/// back, as the record layer asks (`SetTtl::Existing`), not the setting.
fn write_ttl(ttl: SetTtl, prior: Option<&Rrset>, setting: u32) -> u32 {
    match ttl {
        SetTtl::Requested(RrsetTtl::Explicit(ttl))
        | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
        SetTtl::Existing(None) => prior.map_or(setting, |prior| prior.ttl),
        // No default TTL of its own: the layer never passes it, and the setting stands in.
        SetTtl::Existing(Some(RrsetTtl::ProviderDefault))
        | SetTtl::Default
        | SetTtl::Requested(RrsetTtl::ProviderDefault) => setting,
    }
}

impl WholeSet for SelectelV2 {
    type Handle = Record;
    type Snapshot = Rrset;
    /// The zone identifier the read used.
    type Context = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Current<Record, Rrset, String>, Error> {
        self.read_with(zone, name, rtype, TxtBoundaries::Joined)
            .await
    }

    async fn read_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Current<Record, Rrset, String>, Error> {
        let (zone_id, rrset) = self.read_rrset(zone, name, &rtype.to_string()).await?;
        Ok(Current {
            context: zone_id,
            found: rrset.map(|rrset| found(zone, rtype, rrset, txt)),
        })
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        zone_id: &String,
        prior: Option<&Rrset>,
        members: &[Member<'_, Record>],
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let records = members
            .iter()
            .map(|member| match member {
                Member::Kept(record) => Ok(record.handle.clone()),
                Member::Enabled(record) => Ok(Record {
                    disabled: false,
                    ..record.handle.clone()
                }),
                Member::Added(data) => Ok(Record {
                    content: write_content(rtype, data).ok_or(Error::InvalidInput {
                        detail: Detail::constant(
                            "the provider's encoding of this record data is not established",
                        ),
                        code: None,
                        maybe_applied: false,
                    })?,
                    disabled: false,
                }),
            })
            .collect::<Result<Vec<Record>, Error>>()?;
        let ttl = write_ttl(ttl, prior, self.ttl);
        match prior {
            None => {
                self.create_rrset(zone, name, &rtype.to_string(), zone_id, &records, ttl)
                    .await
            }
            Some(prior) => self.update_rrset(zone, zone_id, prior, &records, ttl).await,
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        zone_id: &String,
        prior: &Rrset,
    ) -> Result<(), Error> {
        self.delete_rrset_checked(zone, name, &rtype.to_string(), zone_id, prior)
            .await
    }
}

impl SelectelV2 {
    /// `list_rrsets_with`: every rrset of the zone in the TXT reading `txt`, all pages, under
    /// the zone-ID cache.
    pub(super) async fn list_zone(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        rrsets::check_list_with(self, zone, txt)?;
        let (_, all) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| async move {
                    match self.api.all_rrsets(zone, &id.id).await {
                        Ok(all) => Ok(crate::http::Attempt::Done(all)),
                        Err(Error::ZoneNotFound { .. }) => Ok(crate::http::Attempt::Stale),
                        Err(e) => Err(e),
                    }
                },
            )
            .await?;
        let mut listing = Listing::new_with(zone, txt);
        for rrset in all {
            let name = DomainName::parse(&rrset.name).ok();
            let ttl = RrsetTtl::from_secs(rrset.ttl).ok();
            let enabled: Vec<&str> = rrset
                .records
                .iter()
                .filter(|record| !record.disabled)
                .map(|record| record.content.as_str())
                .collect();
            // A type name that maps to no record type is skipped by the listing, whatever the
            // records hold; the content is then never parsed.
            let records = match rrset.rtype.parse::<RecordType>() {
                Ok(rtype) => enabled
                    .iter()
                    .map(|content| read_content_with(zone, rtype, content, txt))
                    .collect(),
                Err(_) => enabled
                    .iter()
                    .map(|content| RecordData::non_canonical(content))
                    .collect(),
            };
            listing.push(name, &rrset.rtype, ttl, records);
        }
        listing.finish(ProviderId::SelectelV2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rrset(ttl: u32) -> Rrset {
        Rrset {
            id: "rrset-1".into(),
            name: "example.org.".into(),
            rtype: "TXT".into(),
            ttl,
            comment: None,
            managed_by: None,
            records: Vec::new(),
        }
    }

    #[test]
    fn an_existing_ttl_out_of_the_model_is_sent_back_as_stated() {
        let big = rrset(u32::MAX);
        assert_eq!(
            found(&dn(), RecordType::TXT, big.clone(), TxtBoundaries::Joined).ttl,
            None
        );
        assert_eq!(write_ttl(SetTtl::Existing(None), Some(&big), 60), u32::MAX);
        // Without a prior rrset the setting stands in.
        assert_eq!(write_ttl(SetTtl::Existing(None), None, 60), 60);
        let explicit = RrsetTtl::from_secs(300).unwrap();
        assert_eq!(
            write_ttl(SetTtl::Existing(Some(explicit)), Some(&rrset(300)), 60),
            300
        );
        assert_eq!(write_ttl(SetTtl::Requested(explicit), Some(&big), 60), 300);
        assert_eq!(write_ttl(SetTtl::Default, None, 60), 60);
    }

    fn dn() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn kept(strings: &[&[u8]]) -> RecordData {
        CharacterStrings::new(strings.iter().copied())
            .unwrap()
            .to_data()
            .unwrap()
    }

    /// The kept reading keeps the strings of quoted content, reads a string over 255 octets as
    /// its cuts of 255, and keeps unquoted content as non-canonical data; the joined reading
    /// joins as before.
    #[test]
    fn txt_content_in_the_kept_reading() {
        assert_eq!(read_txt_kept(r#""a" "b""#), kept(&[b"a", b"b"]));
        assert_eq!(read_txt_kept(r#""a""b""#), kept(&[b"a", b"b"]));
        assert_eq!(
            read_txt_kept(r#""in\"ner" "\195\169""#),
            kept(&[b"in\"ner", b"\xc3\xa9"])
        );
        assert_eq!(read_txt_kept(r#""""#), kept(&[b""]));
        assert_eq!(read_txt_kept(r#""" "x""#), kept(&[b"", b"x"]));
        assert_eq!(read_txt_kept(r#""a" "" "b""#), kept(&[b"a", b"", b"b"]));
        // Forms with an empty string not seen served: non-canonical data, as listed.
        for raw in [r#""x" """#, r#""a" "" "" "b""#, r#""a" "" "b" "" "c""#] {
            let read = read_txt_kept(raw);
            assert!(!read.is_canonical(), "{raw}");
            assert_eq!(read.as_str(), raw);
        }
        let long = "x".repeat(300);
        assert_eq!(
            read_txt_kept(&format!("\"{long}\" \"y\"")),
            kept(&[&[b'x'; 255], &[b'x'; 45], b"y"])
        );
        assert_eq!(
            read_txt_kept(&format!("\"{}\"", "z".repeat(510))),
            kept(&[&[b'z'; 255], &[b'z'; 255]])
        );
        for raw in ["unquoted", r#""open"#, r#""a" b"#] {
            assert!(!read_txt_kept(raw).is_canonical(), "{raw}");
        }
        assert_eq!(
            read_content_with(&dn(), RecordType::TXT, r#""a" "b""#, TxtBoundaries::Joined),
            Txt::new("ab").unwrap().to_data().unwrap()
        );
        assert_eq!(
            read_content_with(&dn(), RecordType::A, "192.0.2.1", TxtBoundaries::Kept),
            RecordData::parse(RecordType::A, "192.0.2.1").unwrap()
        );
    }

    /// Every form with an empty string beside others but the two seen on 2026-12-09 is not
    /// sent; those two and every form without an empty string are, as canonical text.
    #[test]
    fn kept_forms_not_seen_are_not_sent() {
        assert!(kept_form_seen(RecordType::TXT, &kept(&[b"a", b"b"])));
        assert!(kept_form_seen(RecordType::TXT, &kept(&[b""])));
        assert!(kept_form_seen(
            RecordType::TXT,
            &kept(&[&[b'x'; 255], b"y"])
        ));
        assert!(kept_form_seen(RecordType::TXT, &kept(&[&[b'x'; 255]])));
        assert!(kept_form_seen(
            RecordType::TXT,
            &kept(&[&[b'x'; 255], &[b'y'; 255], b"z"])
        ));
        assert!(kept_form_seen(RecordType::TXT, &kept(&[b"a ", b"b"])));
        assert!(kept_form_seen(RecordType::TXT, &kept(&[b"a", b"", b"b"])));
        assert!(kept_form_seen(RecordType::TXT, &kept(&[b"", b"x"])));
        assert!(!kept_form_seen(RecordType::TXT, &kept(&[b"x", b""])));
        assert!(!kept_form_seen(
            RecordType::TXT,
            &kept(&[b"a", b"", b"", b"b"])
        ));
        assert!(!kept_form_seen(RecordType::TXT, &kept(&[b"", b""])));
        assert!(!kept_form_seen(RecordType::TXT, &kept(&[b"", b"a", b"b"])));
        assert!(!kept_form_seen(
            RecordType::TXT,
            &kept(&[b"a", b"", b"b", b"", b"c"])
        ));
        assert!(!kept_form_seen(
            RecordType::TXT,
            &kept(&[b"a", b"b", b"", b"c"])
        ));
        assert_eq!(
            write_content(RecordType::TXT, &kept(&[b"a", b"b"])).as_deref(),
            Some(r#""a" "b""#)
        );
    }
}
