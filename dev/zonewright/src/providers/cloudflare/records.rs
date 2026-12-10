//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, the listing of a zone, and the mapping between the API's record fields and
//! `RecordData`.
//!
//! The native unit is the individual record with an identifier. The record layer does the checks,
//! takes the per-name lock, reads, evaluates the expectation and computes the difference; it
//! creates the missing records before it deletes the surplus ones, so a replacement that fails
//! part-way leaves a superset of the old or the new values and its repeat completes it. A
//! replacement is several requests: `atomic_rrset_write` is false and the expectation is checked
//! by a read before the writes (`Preconditions::ReadThenWrite`).
//!
//! The documented batch endpoint (`POST /zones/{zone_id}/dns_records/batch`) runs its deletes,
//! patches, puts and posts "in a single database transaction" and applies nothing when one of them
//! fails, but always in that order, deletes first, and "the propagation of changes is not atomic"
//! (<https://developers.cloudflare.com/dns/manage-dns-records/how-to/batch-record-changes/>). It
//! is not used: the name servers could serve the name without any of its values while a
//! replacement propagates, which the create-before-delete order of single requests avoids, and
//! the number of changes one batch takes depends on the zone's plan, which the client cannot see.
//!
//! # Fields per type
//!
//! Sources: the OpenAPI document (<https://github.com/cloudflare/api-schemas>, `openapi.json`,
//! read on 2026-11-14; "the schema"), the developer documentation of the record types
//! (<https://developers.cloudflare.com/dns/manage-dns-records/reference/dns-record-types/>, "the
//! type reference") and `dns-update` (`src/providers/cloudflare.rs`, read on 2026-11-14):
//!
//! | Type   | Fields written                                    | Source                                       |
//! | ------ | ------------------------------------------------- | -------------------------------------------- |
//! | A      | `content`: IPv4 address                           | schema `dns-records_ARecord`                 |
//! | AAAA   | `content`: IPv6 address                           | schema `dns-records_AAAARecord`              |
//! | CNAME  | `content`: host name, no trailing dot             | schema `dns-records_CNAMERecord`; type ref.  |
//! | NS     | `content`: host name, no trailing dot             | schema `dns-records_NSRecord` (example)      |
//! | PTR    | `content`: domain name, no trailing dot           | schema `dns-records_PTRRecord` (example)     |
//! | MX     | `content`: host name; `priority`                  | schema `dns-records_MXRecord`; dns-update    |
//! | TXT    | `content`: quoted character strings with escapes  | schema `dns-records_TXTRecord`; observed     |
//! | CAA    | `data`: `flags`, `tag`, `value` (the value as is) | schema `dns-records_CAARecord`; dns-update   |
//! | SRV    | `data`: `priority`, `weight`, `port`, `target`    | schema `dns-records_SRVRecord`; type ref.    |
//! | TLSA   | `data`: `usage`, `selector`, `matching_type`, `certificate` (hex) | schema `dns-records_TLSARecord`; dns-update |
//! | SSHFP  | `data`: `algorithm`, `type`, `fingerprint` (hex)  | schema; observed 2026-12-08                  |
//! | HTTPS, SVCB | `data`: `priority`, `target`, `value` (the parameters seen) | schema; observed 2026-12-08 |
//! | DS     | `data`: `key_tag`, `algorithm`, `digest_type`, `digest` (hex) | schema; observed 2026-12-09 |
//!
//! Host names are sent in Punycode (the create and update notes of the schema: "Domain names are
//! always represented in Punycode") and without the trailing dot, as every example of the schema,
//! the type reference and `dns-update` spells them. A name the answer gives without the dot is
//! read as absolute (`RecordData::parse`). Three limits keep the client within the sources:
//!
//! - A name that needs an escape (`\.`, `\DDD`) is not sent ([`RrsetBase::can_send`] is false,
//!   `Error::InvalidInput`) unless a record with it exists already, which is then left as it is:
//!   observed against the live API of Cloudflare on 2026-12-08, a CNAME `content`
//!   `a\046b.example.net` was refused (`400`, code 9007, "Content for CNAME record is
//!   invalid."). The root name is sent in the two forms that were observed the same day, stored
//!   and served: a null MX (`0 .`) and an SRV "no service" (`0 0 0 .`).
//! - TXT: see "TXT content" below. A CAA value with a control character or a backslash is not
//!   sent: the API drops a backslash (observed on 2026-12-08, `read_caa`) and refused a tab (a
//!   probe the same day: `400`, code 9333, "Data field \"value\" contains non-printable
//!   characters. Use a zone file escape sequence (RFC 1035 section 5.1) instead.").
//! - SSHFP, HTTPS and SVCB are written from their fields (observed on 2026-12-08, `read_sshfp`,
//!   `read_svcb`); HTTPS and SVCB only in service mode with the parameters seen
//!   (`encode_svcb`). CERT, DNSKEY, LOC, NAPTR, OPENPGPKEY, SMIMEA and URI are carried as their
//!   formatted `content` and not written: the client does not build their `data` objects.
//!   Observed the same day: SMIMEA, URI, NAPTR, CERT and LOC created by their `data` objects were
//!   stored and served; DNSKEY was refused away from the zone apex (code 9222).
//! - DS is written from its fields (`encode_ds`) and read from `data` (`read_ds`), the digest in
//!   either case. Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain
//!   requests): at a name with an NS set (a delegation) the DS was taken, read back and listed
//!   with the digest in upper case, and served by both name servers at once; at a name without
//!   an NS record it was refused, `400`, code 9210, "DS record must have a corresponding NS
//!   record at `<name>`" (as on 2026-12-08), which the client reports as `Error::InvalidInput`
//!   with that code (`ds_without_delegation`). The client does not look for the NS set before
//!   the write: its read is of the name and type written. The record layer refuses a DS at the
//!   zone apex before any request (it was never tried there).
//! - The API has no SOA record; the zone's own NS set is not a record of the listing either (its
//!   name servers serve one, the two name servers the provider assigned, with TTL 86400,
//!   observed on 2026-12-08). A write of the apex NS set is refused before any request
//!   (`ApexNs::NotWritable`, `meta.rs`): observed against the live API of Cloudflare on
//!   2026-12-09 in a zone created for the probe and not delegated, an NS record at the apex was
//!   taken and listed, and the name servers went on serving the two assigned name servers alone;
//!   `ns_ttl` was refused on the Free plan (code 1003).
//!
//! The structured types are read from `data` (the schema marks their `content` read-only and
//! formatted, and the SRV `content` of the type reference leaves the priority out). A record
//! whose fields do not give a valid value is carried as non-canonical data (its `content`), never
//! dropped and never fixed up (design section 4.9).
//!
//! Observed against the live API of Cloudflare on 2026-12-06 (`live_cloudflare_assumptions`,
//! which wrote sets of every type in the table through this client, read them back and asked
//! the zone's name servers): each form above was accepted, read back equal and served as
//! written, with targets inside and outside the zone, a CNAME to the zone itself, a wildcard
//! owner, an SRV whose whole owner name is in `name`, a PTR set in a forward zone, a
//! delegation to a name server inside the zone and one outside (read through the API only),
//! and CAA with `issue`, `issuewild`, `iodef`, the flags 128, the value `;` and a value with a
//! `;` and a space. The name servers served the CAA sets as written, with no record added.
//!
//! Observed against the live API of Cloudflare on 2026-12-07 (plain requests: A, AAAA, CNAME,
//! MX, NS, PTR, SRV, CAA and TLSA at a name below a label and at a wildcard below it, names and
//! values sent in upper case, `proxied` never sent): every record was created; names and host
//! names are stated in lower case without the final dot, whether sent with it or without;
//! AAAA addresses in lower case; a CAA `value` and a TLSA `certificate` keep the case they were
//! sent in; an NS record at a wildcard name is accepted; `proxied` is false. The records of one
//! name and type are listed newest first. The client sends names and host names in lower case,
//! reads values into their canonical form and compares them so, so none of this changes what
//! it reads.
//!
//! # TXT content
//!
//! Observed against the live API of Cloudflare on 2026-12-06 (plain requests: each content
//! created, the `content` of the answer and of a listing afterwards, and what the zone's name
//! server served for the record):
//!
//! - Content in double quotes is read by the rules of a zone file (RFC 1035 section 5.1), each
//!   quoted string one character-string. `"two words"` and `"semi;colon"` were stored as sent
//!   and served as that string; `"a\"b"` was stored as sent and served as `a"b`; `"a\\b"` was
//!   stored as sent and served as `a\b`; `"caf\195\169"` was stored as sent and served as the
//!   two octets; `"part one" "part two"` was stored as sent and served as two
//!   character-strings.
//! - The API may rewrite quoted content before it stores it: `"café"` (raw UTF-8 inside the
//!   quotes) was stored as `"caf\195\169"`, and `"\065BC"` as `"ABC"`. A value therefore
//!   compares by what it decodes to, never by its text.
//! - Content without double quotes is stored as sent and served as one character-string of its
//!   text, spaces included: `plain`, `two words`, `semi;colon`, `a"b`, `café` (served as its
//!   UTF-8 octets). A backslash in it is lost: `a\b` was served as `ab`.
//! - `live_cloudflare_assumptions` of the same day wrote, through this client, a value of 300
//!   octets (two quoted strings) and one with a space, `;` and `=`; both read back equal and
//!   were served.
//!
//! Observed against the live API of Cloudflare on 2026-12-07 (plain requests, each content at
//! a name of its own, the answer, a read by identifier and what both of the zone's name
//! servers served):
//!
//! - A space at the start or at the end inside the quotes (`" lead"`, `"trail "`) was stored
//!   and served as sent; without the quotes it was dropped (` lead` stored and served as
//!   `lead`). Two spaces in a row were kept, quoted and unquoted.
//! - One quoted string of 300 octets was stored as two quoted strings, of 255 and 45 octets,
//!   and served as two character-strings.
//! - Empty content, bare and `""`, was refused: `400`, code 9007, "Content for TXT record is
//!   invalid.". The client refuses an empty value before any write, as before.
//! - On 2026-12-08 a third probe found `"zw\000nul"` stored, listed and served as sent.
//! - A second probe, on 2026-12-08: in quotes, `\001` and a raw control octet (stored as
//!   `\001`), `\009` and a raw tab (stored as `\009`), `\128` and `\255` were stored and served
//!   as those octets; UTF-8 text of 300 octets, in one quoted string and in two (254 and 46
//!   octets), was stored as `\DDD` escapes and served as its octets; exactly 255 octets stayed one
//!   string, 256 became two (255 and 1); `"a\qb"` was stored as `"aqb"` and `"\999"` as
//!   `"\231"`. Without quotes, a raw tab was stored as sent and served as `\009`; `a\\b`,
//!   `a\"b`, `a\065`, `zw-end\` and `\bzw` were served as `a\b`, `a"b`, `aA`, `zw-end` and `bzw`;
//!   `zw-end"` as sent. `"open` and `"a" b`, which are not a sequence of quoted strings, were
//!   stored as sent and served as one string of that text, quotes included.
//!
//! So the client writes every TXT value in one form, its canonical text: quoted
//! character-strings of at most 255 octets with `\"`, `\\` and `\DDD`, at both levels
//! (`txt_plain_only` is false), any octet included. It reads content as the name
//! servers serve it ([`read_txt`]): a sequence of quoted strings by zone-file rules, any other
//! content as one string of its text with its backslash escapes read.
//!
//! Refused with `Error::InvalidInput` before any write ([`sendable_txt`]): an empty value, which
//! the API refuses.
//!
//! # TXT strings kept
//!
//! The kept reading (`TxtBoundaries::Kept`, design section 4.4) is offered: the API stores
//! quoted strings as sent and the name servers serve them so (`"part one" "part two"` as two
//! character-strings, observed on 2026-12-06; a string of 255 octets stays one, observed on
//! 2026-12-08). A kept write sends the canonical text of the record, its strings quoted one by
//! one, as a joined write does. A kept read ([`read_value_with`]) takes content that is a
//! sequence of quoted strings string by string (`RecordData::from_provider_kept`), and any other
//! content as the string the name servers serve for it, with its escapes read, over 255 octets
//! in cuts of 255. A quoted string of more than 255 octets is never listed: the API stores it as
//! strings of 255 octets and the rest (observed on 2026-12-07 and 2026-12-08). Quoted content
//! in a shape not seen listed is non-canonical data ([`kept_shape_seen`]): two strings with
//! nothing between them (`"a""b"` is stored as `"a" "b"`, so it is never listed so), and an
//! empty string in any form but `"a" "" "b"`, the one form the client writes with an empty
//! string beside others (first, last, two in a row, or with more strings around it).
//!
//! Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain requests: each
//! content created, read by identifier, listed, and asked at both of the zone's name servers):
//! `"a" "" "b"` was stored, listed and served as the strings `a`, ``, `b`; `"a""b"` was stored
//! and listed as `"a" "b"` and served as two strings (the client writes one space between
//! strings, so this is a spelling only); UTF-8 text in two strings of 254 and 46 octets was
//! listed with every octet outside ASCII as a `\DDD` escape, the cuts kept, and served as 254
//! and 46 octets; unquoted content of 300 octets was listed as sent and served as strings of 255
//! and 45 octets. So `"a" "" "b"`, an empty string between two others, is written and read in
//! the kept reading, and listed unquoted content over 255 octets reads as its cuts of 255.
//!
//! Refused with `Error::InvalidInput` after the read and before any write ([`sendable_txt_data`]):
//! a record with an empty string in any form but `"a" "" "b"` (decision 149 (7)): first or last,
//! alone or beside others, two in a row, or more strings around it. Empty content, bare and
//! `""`, was refused (code 9007, observed on 2026-12-07); an empty string first or last beside
//! others was not tried. Refused after the read and before any write as well
//! ([`two_cuts_of_one_value`]): a set in which a record to be created or changed holds the joined
//! value of another record of the set in other strings (`"ab"` and `"a" "b"`), since whether the
//! provider takes such a pair was not observed (it refuses an identical record, code 81058).
//!
//! # Attributes the model does not carry
//!
//! `comment`, `tags`, `proxied`, `private_routing` (A and AAAA) and `settings` (`ipv4_only`,
//! `ipv6_only`, `flatten_cname`) belong to each record (schema `dns-records_dns-record-shared-
//! fields`). The layer leaves a record that keeps its value alone, so all of them survive; a TTL
//! change and the in-place change of a CNAME are `PATCH` requests that name only the changed
//! field. A new record in an existing rrset takes over `proxied`, `private_routing` and
//! `settings` when every record read agrees on them, since they change what the name servers
//! answer (a create into a new rrset sends none of them; observed against the live API of
//! Cloudflare on 2026-12-06, `live_cloudflare_assumptions`: such A, AAAA and CNAME records were
//! served with their own content, so they were not proxied); when the records disagree, a write that has to create a record is refused
//! (`Error::InvalidInput`) instead of choosing for the caller. A new record gets no comment and
//! no tags.
//!
//! # TTL
//!
//! A TTL of `1` means automatic and reads as the provider's default (`RrsetTtl::ProviderDefault`);
//! the rrset's TTL is the smallest explicit one, else the provider's default (design section
//! 3.6, `TtlSupport::PerRecord`). The provider's default is requested with `1` on a create and
//! on a `PATCH`, which also turns an explicit TTL back into automatic: the schema of a record's
//! `ttl` is the same for both, "Setting to 1 means 'automatic'"
//! (<https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/create/>
//! and `…/methods/edit/`, read on 2026-11-14). "All proxied records have a TTL of Auto ... This
//! value cannot be edited"
//! (<https://developers.cloudflare.com/dns/manage-dns-records/reference/ttl/>): a requested
//! explicit TTL for a proxied record is `Error::InvalidInput`, while the provider's default is
//! what a proxied record has anyway. Observed against the live API of Cloudflare on 2026-12-06
//! (`live_cloudflare_assumptions`): a create with `ttl: 1` read back as `1`; a `PATCH` with the
//! type and `ttl` alone changed 60 to 120 and back on A, MX, SRV, CAA, TLSA, TXT and CNAME
//! records and left their values as they were, turned `1` into 60 and 60 into `1`; a `PATCH`
//! with the type and `content` changed a CNAME target in place.
//!
//! Both refusals (a requested TTL for a proxied record, a create into an rrset whose records
//! disagree) are made in `PerRecord::check_plan`, over every request of the plan before the
//! first is sent, so a refused operation writes nothing: no TTL change of another record of the
//! set goes out ahead of the refused create. `create` and `update` repeat the checks.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};

use crate::error::Error;
use crate::http::{Attempt, ZoneId};
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::provider::ZoneListing;
use crate::record::{
    Caa, CharacterStrings, Ds, RecordData, RecordType, RrsetTtl, SvcParam, Svcb, Tlsa, Ttl, Txt,
    TxtBoundaries, TxtDialect,
};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored,
};

use super::api::{NewRecord, Record, RecordPatch, Written};
use super::client::Cloudflare;
use super::config::TTL_AUTOMATIC;

/// The records of one name and type in a listing: the parsed name and the records.
type Group<'a> = (Option<DomainName>, Vec<&'a Record>);

/// The value a TXT record's `content` holds, as the API serves it (module documentation, "TXT
/// content"): content that is a sequence of quoted strings is read by zone-file rules, string by
/// string; any other content is one string of its text, with a backslash escape read as the
/// octet it names and a backslash at the end dropped. `None` only for content whose value the
/// record model cannot hold (more octets than a TXT value takes).
// Observed against the live API of Cloudflare on 2026-12-06 and 2026-12-08 (plain requests: the
// `content` of the answer and of a read by identifier, and what both of the zone's name servers
// served): unquoted `a\\b`, `a\"b`, `a\065`, `zw-end\` and `\bzw` were stored as sent and
// served as `a\b`, `a"b`, `aA`, `zw-end` and `bzw`; `"open` and `"a" b`, quoted content that is
// not a sequence of quoted strings, were stored as sent and served as one string of that text,
// quotes included.
pub(super) fn read_txt(content: &str) -> Option<Txt> {
    let octets = quoted_strings(content).unwrap_or_else(|| unquoted_text(content));
    Txt::new(octets).ok()
}

/// The octets of `content` when it is a sequence of quoted strings, each closed by a quote and
/// followed by spaces, the next string or the end; `None` otherwise.
fn quoted_strings(content: &str) -> Option<Vec<u8>> {
    let mut rest = content.trim().as_bytes();
    if rest.first() != Some(&b'"') {
        return None;
    }
    let mut out = Vec::new();
    while !rest.is_empty() {
        rest = rest.strip_prefix(b"\"")?;
        loop {
            let (&byte, tail) = rest.split_first()?;
            rest = tail;
            match byte {
                b'"' => break,
                b'\\' => {
                    let (octet, tail) = escaped(rest)?;
                    out.push(octet);
                    rest = tail;
                }
                other => out.push(other),
            }
        }
        rest = rest.trim_ascii_start();
    }
    Some(out)
}

/// The octets of unquoted `content`: its text with each backslash escape read as the octet it
/// names, and a backslash at the end dropped.
fn unquoted_text(content: &str) -> Vec<u8> {
    let mut rest = content.as_bytes();
    let mut out = Vec::with_capacity(rest.len());
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match escaped(rest) {
            Some((octet, tail)) => {
                out.push(octet);
                rest = tail;
            }
            None => break,
        }
    }
    out
}

/// The octet a backslash escape names and the text after it: three digits are the octet's value
/// (taken modulo 256, as the API stores `\999` as `\231`); any other character is itself.
/// `None` at the end of the text.
// Observed against the live API of Cloudflare on 2026-12-08: `"\999"` was stored as `"\231"`, and
// `"a\qb"` as `"aqb"`.
fn escaped(rest: &[u8]) -> Option<(u8, &[u8])> {
    match rest {
        [a, b, c, tail @ ..] if [a, b, c].iter().all(|d| d.is_ascii_digit()) => {
            let value = u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0');
            Some((u8::try_from(value % 256).ok()?, tail))
        }
        [first, tail @ ..] => Some((*first, tail)),
        [] => None,
    }
}

/// Whether the client sends `value` (module documentation, "TXT content"): every value that is
/// not empty (the API refuses an empty one), in quoted strings with escapes.
pub(super) fn sendable_txt(value: &Txt) -> bool {
    !value.as_bytes().is_empty()
}

/// Whether the client sends TXT `data` of either reading (module documentation, "TXT strings
/// kept"): no string is empty, or the strings are the one form seen with an empty string, three
/// with the empty one in the middle (`"a" "" "b"`; decision 149 (7)). For a value of the joined
/// reading that is [`sendable_txt`]: its strings are 255-octet cuts and a last one that is empty
/// only for the empty value.
// Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain requests): `"a" ""
// "b"` was stored, listed and served as the three strings; an empty string first or last was
// not tried, and empty content was refused (code 9007, 2026-12-07).
fn sendable_txt_data(data: &RecordData) -> bool {
    CharacterStrings::from_data(data).is_ok_and(|strings| match strings.strings() {
        [a, empty, b] if empty.is_empty() => !a.is_empty() && !b.is_empty(),
        strings => !strings.is_empty() && strings.iter().all(|s| !s.is_empty()),
    })
}

/// The refusal of a TXT value the client does not send.
pub(super) fn unsendable_txt() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider refuses an empty TXT value"),
        code: None,
        maybe_applied: false,
    }
}

// ---- Reading -------------------------------------------------------------------------------------

/// A JSON number as an integer within `T`'s range.
fn number<T: TryFrom<u64>>(value: Option<&Value>) -> Option<T> {
    value
        .and_then(Value::as_u64)
        .and_then(|n| T::try_from(n).ok())
}

/// A string field of a `data` object.
fn text_field<'a>(data: &'a Value, key: &str) -> Option<&'a str> {
    data.get(key).and_then(Value::as_str)
}

/// Whether quoted `content` has a shape the API was seen to list and its name servers to serve
/// string by string: quoted strings separated by white space, none of them empty, or the three
/// strings of `"a" "" "b"` (the one form with an empty string that the client writes,
/// [`sendable_txt_data`]; decision 149 (7)).
// Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain requests: the
// content created, read back, listed and asked at the zone's name servers): `"a" "" "b"` was
// stored, listed and served as the strings `a`, ``, `b`; `"a""b"` was stored and listed as
// `"a" "b"`, so content with nothing between two strings was not seen listed; no other form with
// an empty string was tried.
fn kept_shape_seen(content: &str) -> bool {
    let mut empty = Vec::new();
    let mut rest = content.trim().as_bytes();
    while let Some(string) = rest.strip_prefix(b"\"") {
        let mut end = 0;
        loop {
            match string.get(end) {
                Some(b'"') => break,
                // An escape: the backslash and the octet after it (the digits of `\DDD` that
                // follow are never a quote).
                Some(b'\\') => end += 2,
                Some(_) => end += 1,
                None => return false,
            }
        }
        empty.push(end == 0);
        let Some(after) = string.get(end + 1..) else {
            return false;
        };
        rest = after.trim_ascii_start();
        if !rest.is_empty() && rest.len() == after.len() {
            return false;
        }
    }
    rest.is_empty()
        && match empty.as_slice() {
            [false, true, false] => true,
            shape => !shape.is_empty() && shape.iter().all(|empty| !empty),
        }
}

/// The value of one record in the TXT reading `txt` (module documentation, "TXT strings kept"):
/// [`read_value`] except for TXT in the kept reading.
pub(super) fn read_value_with(
    rtype: RecordType,
    record: &Record,
    txt: TxtBoundaries,
) -> RecordData {
    if rtype != RecordType::TXT || txt == TxtBoundaries::Joined {
        return read_value(rtype, record);
    }
    let content = record.content.as_deref().unwrap_or_default();
    if quoted_strings(content).is_some() {
        if !kept_shape_seen(content) {
            return RecordData::non_canonical(content);
        }
        // A sequence of quoted strings, read string by string by zone-file rules. The API
        // stores escapes in a normal form (`"\999"` as `"\231"`, `"a\qb"` as `"aqb"`,
        // observed on 2026-12-08), which that reading takes as the joined reading does.
        return RecordData::from_provider_kept(
            RecordType::TXT,
            content,
            None,
            TxtDialect::Presentation,
        );
    }
    // Any other content is the string the name servers serve for it (module documentation,
    // "TXT content"), over 255 octets in cuts of 255: observed against the live API of
    // Cloudflare on 2026-12-09 (a probe of plain requests), unquoted content of 300 octets was
    // listed as one word and served as strings of 255 and 45 octets.
    let octets = unquoted_text(content);
    let strings: Vec<Vec<u8>> = if octets.len() <= 255 {
        vec![octets]
    } else {
        octets.chunks(255).map(<[u8]>::to_vec).collect()
    };
    CharacterStrings::new(strings)
        .ok()
        .and_then(|strings| strings.to_data().ok())
        .unwrap_or_else(|| RecordData::non_canonical(content))
}

/// The value of one record (see the module documentation).
pub(super) fn read_value(rtype: RecordType, record: &Record) -> RecordData {
    let parsed = match rtype {
        RecordType::MX => read_mx(record),
        RecordType::SRV => record.data.as_ref().and_then(read_srv),
        RecordType::CAA => record.data.as_ref().and_then(read_caa),
        RecordType::TLSA => record.data.as_ref().and_then(read_tlsa),
        RecordType::SSHFP => record.data.as_ref().and_then(read_sshfp),
        RecordType::HTTPS | RecordType::SVCB => {
            record.data.as_ref().and_then(|data| read_svcb(rtype, data))
        }
        RecordType::DS => record.data.as_ref().and_then(read_ds),
        _ => None,
    };
    match (parsed, record.content.as_deref()) {
        (Some(data), _) => data,
        // The types read from their fields, without usable fields: the formatted content,
        // non-canonical.
        (None, Some(content))
            if matches!(
                rtype,
                RecordType::MX
                    | RecordType::SRV
                    | RecordType::CAA
                    | RecordType::TLSA
                    | RecordType::SSHFP
                    | RecordType::HTTPS
                    | RecordType::SVCB
                    | RecordType::DS
            ) =>
        {
            RecordData::non_canonical(content)
        }
        (None, Some(content)) if rtype == RecordType::TXT => read_txt(content)
            .and_then(|value| value.to_data().ok())
            .unwrap_or_else(|| RecordData::non_canonical(content)),
        // Every other type: its content, through the parser.
        // Source: the schema gives `content` as the value of A, AAAA, CNAME, NS, PTR and TXT;
        // for the other types it is the "formatted content", carried as data where it parses.
        (None, Some(content)) => {
            RecordData::from_provider(rtype, content, None, TxtDialect::Presentation)
        }
        (None, None) => RecordData::non_canonical(""),
    }
}

/// MX: `priority`, then the host name in `content`.
// Source: the schema, `dns-records_MXRecord` (`content`: "A valid mail server hostname";
// `priority`: 0 to 65535, "Required for MX"); dns-update reads the same two fields.
fn read_mx(record: &Record) -> Option<RecordData> {
    let preference: u16 = number(record.priority.as_ref())?;
    let exchange = record.content.as_deref()?;
    RecordData::parse_provider(RecordType::MX, &format!("{preference} {exchange}"), None).ok()
}

/// SRV: the four components of `data`.
// Source: the schema, `dns-records_SRVRecord.data` (`priority`, `weight`, `port`: 0 to 65535;
// `target`: a host name); the type reference's example sends exactly these four.
fn read_srv(data: &Value) -> Option<RecordData> {
    let priority: u16 = number(data.get("priority"))?;
    let weight: u16 = number(data.get("weight"))?;
    let port: u16 = number(data.get("port"))?;
    let target = text_field(data, "target")?;
    RecordData::parse_provider(
        RecordType::SRV,
        &format!("{priority} {weight} {port} {target}"),
        None,
    )
    .ok()
}

/// CAA: `flags`, `tag` and the value itself.
// Source: the schema, `dns-records_CAARecord.data` (`flags` 0 to 255, `tag` "Name of the property
// controlled by this record", `value` "Value of the record"); dns-update builds the value from
// the same string. Tags compare case-insensitively (RFC 8659 section 4.1), so the tag is
// lowercased as the canonical form writes it (design section 4.5).
// Observed against the live API of Cloudflare on 2026-12-08 (a probe of plain requests): a
// `value` with `é` was stored as `\195\169` escapes and served as the two octets, and a `value`
// with a backslash was stored and served without it; the value is therefore read with its
// escapes decoded.
fn read_caa(data: &Value) -> Option<RecordData> {
    let caa = Caa {
        flags: number(data.get("flags"))?,
        tag: text_field(data, "tag")?.to_ascii_lowercase(),
        value: unquoted_text(text_field(data, "value")?),
    };
    caa.to_data().ok()
}

/// TLSA: the three numbers and the association data in hex.
// Source: the schema, `dns-records_TLSARecord.data` (`usage`, `selector`, `matching_type` 0 to
// 255, `certificate`); dns-update reads and writes `certificate` as hex.
fn read_tlsa(data: &Value) -> Option<RecordData> {
    let usage: u8 = number(data.get("usage"))?;
    let selector: u8 = number(data.get("selector"))?;
    let matching: u8 = number(data.get("matching_type"))?;
    let certificate = text_field(data, "certificate")?;
    RecordData::parse_provider(
        RecordType::TLSA,
        &format!("{usage} {selector} {matching} {certificate}"),
        None,
    )
    .ok()
}

/// SSHFP: `algorithm`, `type` and the fingerprint in hex.
// Source: the schema, `dns-records_SSHFPRecord.data`. Observed against the live API of Cloudflare
// on 2026-12-08 (a probe of plain requests): `{"algorithm": 4, "type": 2, "fingerprint": <hex>}`
// was stored with the fingerprint as sent, formatted as `4 2 <hex>` in `content`, and served.
fn read_sshfp(data: &Value) -> Option<RecordData> {
    let algorithm: u8 = number(data.get("algorithm"))?;
    let fp_type: u8 = number(data.get("type"))?;
    let fingerprint = text_field(data, "fingerprint")?;
    RecordData::parse_provider(
        RecordType::SSHFP,
        &format!("{algorithm} {fp_type} {fingerprint}"),
        None,
    )
    .ok()
}

/// HTTPS and SVCB: `priority`, `target` and the parameters in `value`.
// Source: the schema, `dns-records_HTTPSRecord.data` and `dns-records_SVCBRecord.data`. Observed
// against the live API of Cloudflare on 2026-12-08 (a probe of plain requests): HTTPS with target
// `.` and `value` `alpn="h2"`, HTTPS with target `svc.example.net` and `value` `alpn="h2,h3"
// port="8443"`, and SVCB with that target and `value` `port="8443"` were stored with the target
// given a final dot and the `value` as sent, formatted as `<priority> <target> <value>` in
// `content`, and served.
fn read_svcb(rtype: RecordType, data: &Value) -> Option<RecordData> {
    let priority: u16 = number(data.get("priority"))?;
    let target = text_field(data, "target")?;
    let value = text_field(data, "value")?;
    RecordData::parse_provider(rtype, &format!("{priority} {target} {value}"), None).ok()
}

/// DS: `key_tag`, `algorithm`, `digest_type` and the digest in hex, in either case.
// Source: the schema, `dns-records_DSRecord.data`. Observed against the live API of Cloudflare on
// 2026-12-09 (a probe of plain requests): a DS created with
// `{"key_tag": 12345, "algorithm": 13, "digest_type": 2, "digest": <hex in lower case>}` was read
// by identifier and listed with that `data`, the digest in upper case, and the `content`
// `12345 13 2 <hex in upper case>`; the canonical form folds the case.
fn read_ds(data: &Value) -> Option<RecordData> {
    let key_tag: u16 = number(data.get("key_tag"))?;
    let algorithm: u8 = number(data.get("algorithm"))?;
    let digest_type: u8 = number(data.get("digest_type"))?;
    let digest = text_field(data, "digest")?;
    RecordData::parse_provider(
        RecordType::DS,
        &format!("{key_tag} {algorithm} {digest_type} {digest}"),
        None,
    )
    .ok()
}

/// A record's TTL: `ProviderDefault` for automatic (`1`), `None` for an answer without a usable
/// `ttl` (the schema requires one).
pub(super) fn read_ttl(record: &Record) -> Option<RrsetTtl> {
    match record.ttl? {
        TTL_AUTOMATIC => Some(RrsetTtl::ProviderDefault),
        secs => Ttl::from_secs(secs).ok().map(RrsetTtl::Explicit),
    }
}

/// The `ttl` a write sends: the number, or `1` for the provider's default ("automatic").
pub(super) fn write_ttl(ttl: RrsetTtl) -> u32 {
    match ttl {
        RrsetTtl::Explicit(ttl) => ttl.as_secs(),
        RrsetTtl::ProviderDefault => TTL_AUTOMATIC,
    }
}

// ---- Writing -------------------------------------------------------------------------------------

/// The fields of a value as the API takes them.
#[derive(Debug, PartialEq)]
pub(super) enum Encoded {
    /// `content`.
    Content(String),
    /// `content` and `priority` (MX).
    WithPriority(String, u16),
    /// `data`.
    Data(Value),
}

/// A name in canonical text as the API spells it: without the trailing dot. `None` for the
/// root and for a name with an escape (see the module documentation).
fn write_name(text: &str) -> Option<&str> {
    let bare = text.strip_suffix('.')?;
    (!bare.is_empty() && !bare.contains('\\')).then_some(bare)
}

/// The API's fields for a canonical value, or `None` when the client cannot send it (see the
/// module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    let text = data.as_str();
    match rtype {
        RecordType::A | RecordType::AAAA => Some(Encoded::Content(text.to_owned())),
        RecordType::CNAME | RecordType::NS | RecordType::PTR => {
            write_name(text).map(|name| Encoded::Content(name.to_owned()))
        }
        RecordType::MX => encode_mx(text),
        RecordType::TXT => encode_txt(data),
        RecordType::SRV => encode_srv(text),
        RecordType::CAA => encode_caa(data),
        RecordType::TLSA => encode_tlsa(data),
        RecordType::SSHFP => encode_sshfp(text),
        RecordType::HTTPS | RecordType::SVCB => encode_svcb(data),
        RecordType::DS => encode_ds(data),
        _ => None,
    }
}

/// DS: the four fields in `data`, the digest in lower-case hex (see [`read_ds`]).
// Source: the schema, `dns-records_DSRecord.data` (`key_tag`, `algorithm`, `digest_type`,
// `digest`). Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain
// requests): this `data` at a name with an NS record was taken (`200`) and served as written; at
// a name without one it was refused (`400`, code 9210, [`ds_without_delegation`]).
fn encode_ds(data: &RecordData) -> Option<Encoded> {
    let ds = Ds::from_data(data).ok()?;
    let digest: String = ds.digest.iter().map(|b| format!("{b:02x}")).collect();
    Some(Encoded::Data(json!({
        "key_tag": ds.key_tag,
        "algorithm": ds.algorithm,
        "digest_type": ds.digest_type,
        "digest": digest,
    })))
}

/// The refusal of a DS record at a name without an NS rrset, from the provider's code 9210: the
/// caller's request, not a passing state, so `Error::InvalidInput` with the provider's code and
/// the `maybe_applied` of the refusal.
// Observed against the live API of Cloudflare on 2026-12-09 (a probe of plain requests): a DS at
// a name without an NS record was answered `400`, `errors: [{"code": 9210, "message": "DS record
// must have a corresponding NS record at <name>"}]`; with an NS set at the name first, the same
// DS was taken.
fn ds_without_delegation(refusal: &Error) -> Option<Error> {
    match refusal {
        Error::Rejected {
            code: Some(code),
            maybe_applied,
            ..
        } if code.as_str() == "9210" => Some(Error::InvalidInput {
            detail: Detail::constant(
                "a DS rrset is written only at a delegation: the provider requires an NS rrset \
                 at the same name (code 9210)",
            ),
            code: Some(code.clone()),
            maybe_applied: *maybe_applied,
        }),
        _ => None,
    }
}

/// MX: the canonical text is `<preference> <name>`.
// Source: the schema, `dns-records_MXRecord`; dns-update sends `content` and `priority`.
// Observed against the live API of Cloudflare on 2026-12-08 (a probe of plain requests): a null
// MX, `content` `.` with `priority` 0, was stored as sent and served as `0 .`.
fn encode_mx(text: &str) -> Option<Encoded> {
    if text == "0 ." {
        return Some(Encoded::WithPriority(".".to_owned(), 0));
    }
    let (preference, exchange) = text.split_once(' ')?;
    Some(Encoded::WithPriority(
        write_name(exchange)?.to_owned(),
        preference.parse().ok()?,
    ))
}

/// TXT: the canonical text, quoted character-strings with escapes, for the values the client
/// sends ([`sendable_txt`]).
// Source: the schema, `dns-records_TXTRecord.content` ("quoted \"character strings\" (RFC 1035),
// each with a length of up to 255 bytes"), and the type reference (strings delimited by double
// quotes, spaces inside). The escapes: observed against the live API of Cloudflare on
// 2026-12-06 (module documentation, "TXT content").
fn encode_txt(data: &RecordData) -> Option<Encoded> {
    // Either reading: the canonical text spells the record's strings, each quoted (module
    // documentation, "TXT strings kept").
    Txt::from_data(data).ok()?;
    sendable_txt_data(data).then(|| Encoded::Content(data.as_str().to_owned()))
}

/// SRV: the canonical text is `<priority> <weight> <port> <target>`.
// Source: the schema, `dns-records_SRVRecord.data`; the type reference's create example.
// Observed against the live API of Cloudflare on 2026-12-08 (a probe of plain requests): an SRV
// "no service", `0 0 0` with the target `.`, was stored as sent and served as `0 0 0 .`.
fn encode_srv(text: &str) -> Option<Encoded> {
    if text == "0 0 0 ." {
        return Some(Encoded::Data(json!({
            "priority": 0,
            "weight": 0,
            "port": 0,
            "target": ".",
        })));
    }
    let mut fields = text.splitn(4, ' ');
    let priority: u16 = fields.next()?.parse().ok()?;
    let weight: u16 = fields.next()?.parse().ok()?;
    let port: u16 = fields.next()?.parse().ok()?;
    let target = write_name(fields.next()?)?;
    Some(Encoded::Data(json!({
        "priority": priority,
        "weight": weight,
        "port": port,
        "target": target,
    })))
}

/// CAA: the value as a string: UTF-8 text without a control character and without a backslash,
/// which the API drops (see [`read_caa`]).
// Source: the schema, `dns-records_CAARecord.data`; dns-update. The value outside ASCII and the
// backslash: observed against the live API of Cloudflare on 2026-12-08 (`read_caa`).
fn encode_caa(data: &RecordData) -> Option<Encoded> {
    let caa = Caa::from_data(data).ok()?;
    let value = std::str::from_utf8(&caa.value).ok()?;
    if value.chars().any(|c| c.is_control() || c == '\\') {
        return None;
    }
    Some(Encoded::Data(json!({
        "flags": caa.flags,
        "tag": caa.tag,
        "value": value,
    })))
}

/// TLSA: the association data in lowercase hex.
// Source: the schema, `dns-records_TLSARecord.data`; dns-update writes `certificate` as hex.
fn encode_tlsa(data: &RecordData) -> Option<Encoded> {
    let tlsa = Tlsa::from_data(data).ok()?;
    let certificate: String = tlsa.data.iter().map(|b| format!("{b:02x}")).collect();
    Some(Encoded::Data(json!({
        "usage": tlsa.usage,
        "selector": tlsa.selector,
        "matching_type": tlsa.matching_type,
        "certificate": certificate,
    })))
}

/// SSHFP: the canonical text is `<algorithm> <type> <fingerprint in hex>` (see [`read_sshfp`]).
fn encode_sshfp(text: &str) -> Option<Encoded> {
    let mut fields = text.splitn(3, ' ');
    let algorithm: u8 = fields.next()?.parse().ok()?;
    let fp_type: u8 = fields.next()?.parse().ok()?;
    let fingerprint = fields.next()?;
    fingerprint.bytes().all(|b| b.is_ascii_hexdigit()).then(|| {
        Encoded::Data(json!({
            "algorithm": algorithm,
            "type": fp_type,
            "fingerprint": fingerprint,
        }))
    })
}

/// HTTPS and SVCB in the forms that were observed (see [`read_svcb`]): service mode (a priority
/// above 0) with at least one parameter, the target `.` or a name sent without its final dot,
/// and only the parameters `mandatory` (one key), `alpn`, `no-default-alpn` (without a value),
/// `port`, `ipv4hint` and `ipv6hint` (one address each), each value in double quotes. Other
/// parameters, and lists the probes did not send, are not sent: their spelling in `value` was not
/// observed. Alias mode (priority 0) and an empty parameter list (`"value": ""`) are not sent
/// either: no probe tried them.
// Observed against the live API of Cloudflare on 2026-12-08 (a probe of plain requests): HTTPS
// with `value` `alpn="h2" ipv4hint="192.0.2.1" ipv6hint="2001:db8::1"` and with
// `mandatory="alpn" alpn="h2" no-default-alpn` were stored (the second as `no-default-alpn=""`)
// and served as `alpn="h2" ipv4hint=192.0.2.1 ipv6hint=2001:db8::1` and `mandatory=alpn
// alpn="h2" no-default-alpn`.
fn encode_svcb(data: &RecordData) -> Option<Encoded> {
    let svcb = Svcb::from_data(data).ok()?;
    if svcb.priority == 0 || svcb.params.is_empty() {
        return None;
    }
    let target = svcb.target.as_str();
    let target = if target == "." {
        "."
    } else {
        write_name(target)?
    };
    let mut params = Vec::new();
    for param in &svcb.params {
        match param {
            SvcParam::Alpn(ids) => {
                let ids: Vec<&str> = ids
                    .iter()
                    .map(|id| std::str::from_utf8(id).ok())
                    .collect::<Option<_>>()?;
                let plain = |id: &&str| {
                    !id.is_empty()
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"-._/".contains(&b))
                };
                if !ids.iter().all(plain) {
                    return None;
                }
                params.push(format!("alpn=\"{}\"", ids.join(",")));
            }
            SvcParam::Port(port) => params.push(format!("port=\"{port}\"")),
            SvcParam::NoDefaultAlpn => params.push("no-default-alpn".to_owned()),
            SvcParam::Ipv4Hint(addresses) => match addresses.as_slice() {
                [address] => params.push(format!("ipv4hint=\"{address}\"")),
                _ => return None,
            },
            SvcParam::Ipv6Hint(addresses) => match addresses.as_slice() {
                [address] => params.push(format!("ipv6hint=\"{address}\"")),
                _ => return None,
            },
            SvcParam::Mandatory(keys) => match keys.as_slice() {
                [1] => params.push("mandatory=\"alpn\"".to_owned()),
                _ => return None,
            },
            _ => return None,
        }
    }
    Some(Encoded::Data(json!({
        "priority": svcb.priority,
        "target": target,
        "value": params.join(" "),
    })))
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

// ---- Attributes ----------------------------------------------------------------------------------

/// The attributes of a record that change what the name servers answer and that a new record
/// of the same rrset takes over (see the module documentation).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Attributes {
    /// `proxied`.
    proxied: bool,
    /// `private_routing`.
    private_routing: bool,
    /// `settings` without the entries that hold their documented default, `false`; `None` when
    /// nothing is left.
    // Source: the schema, `dns-records_settings` and the CNAME `settings`: `ipv4_only`,
    // `ipv6_only` and `flatten_cname`, each with `"default": false`.
    settings: Option<Value>,
}

impl Attributes {
    fn of(record: &Record) -> Attributes {
        let settings = match &record.settings {
            Some(Value::Object(map)) => {
                let kept: Map<String, Value> = map
                    .iter()
                    .filter(|(_, v)| **v != Value::Bool(false))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                (!kept.is_empty()).then_some(Value::Object(kept))
            }
            // Absent or null: nothing set. Anything else is kept as read, so it only ever
            // compares equal to the same thing.
            None | Some(Value::Null) => None,
            Some(other) => Some(other.clone()),
        };
        Attributes {
            proxied: record.proxied.unwrap_or(false),
            private_routing: record.private_routing.unwrap_or(false),
            settings,
        }
    }
}

/// One record as the layer sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Handle {
    /// The record's identifier.
    id: String,
    /// Its attributes.
    attributes: Attributes,
}

/// What the read hands to every write.
#[derive(Debug)]
pub(crate) struct ReadContext {
    /// The zone identifier the read used.
    zone_id: String,
    /// The TXT reading of the read, in which a later read of the operation compares.
    txt: TxtBoundaries,
    /// The attributes a new record takes over: those every record read agrees on (the defaults
    /// for an rrset without records), `None` when the records disagree.
    inherit: Option<Attributes>,
    /// For TXT, each record read by its identifier with its joined value (`None` where the
    /// content has none), for [`two_cuts_of_one_value`]; empty for other types.
    joined: Vec<(String, Option<Txt>)>,
}

/// Whether a TXT record the plan creates or changes holds the joined value of another record
/// the set will hold, in other strings (module documentation, "TXT strings kept"). Cloudflare
/// refuses a record identical to one it holds (code 81058); whether it takes two records of one
/// joined value in different strings was not observed, and a plan the provider refused after
/// its first create would be left half-applied.
fn two_cuts_of_one_value(context: &ReadContext, steps: &[Step<'_, Handle>]) -> bool {
    let mut staying: Vec<(&str, &Option<Txt>)> = context
        .joined
        .iter()
        .map(|(id, value)| (id.as_str(), value))
        .collect();
    let mut new: Vec<Option<Txt>> = Vec::new();
    for step in steps {
        match step {
            Step::Create { data, .. } => new.push(Txt::from_data(data).ok()),
            Step::Delete(record) => staying.retain(|(id, _)| *id != record.handle.id),
            Step::Update { record, update } => {
                if let Some(data) = update.data {
                    staying.retain(|(id, _)| *id != record.handle.id);
                    new.push(Txt::from_data(data).ok());
                }
            }
        }
    }
    new.iter().enumerate().any(|(i, value)| {
        value.is_some()
            && (staying.iter().any(|(_, other)| *other == value)
                || new
                    .iter()
                    .enumerate()
                    .any(|(j, other)| i != j && other == value))
    })
}

// ---- The layer's traits --------------------------------------------------------------------------

impl RrsetBase for Cloudflare {
    fn provider(&self) -> ProviderId {
        ProviderId::Cloudflare
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        encode(rtype, data).is_some()
    }
}

impl PerRecord for Cloudflare {
    type Handle = Handle;
    type Context = ReadContext;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Handle, ReadContext>, Error> {
        self.read_with(zone, name, rtype, TxtBoundaries::Joined)
            .await
    }

    async fn read_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<RecordsRead<Handle, ReadContext>, Error> {
        let (zone_id, records) = self.read_records(zone, name, rtype).await?;
        let mut stored: Vec<Stored<Handle>> = records
            .iter()
            .map(|record| Stored {
                data: read_value_with(rtype, record, txt),
                enabled: true,
                ttl: read_ttl(record),
                handle: Handle {
                    id: record.id.clone(),
                    attributes: Attributes::of(record),
                },
            })
            .collect();
        // Proxied records first (see the module documentation); the sort is stable.
        stored.sort_by_key(|record| !record.handle.attributes.proxied);
        let inherit = match stored.split_first() {
            None => Some(Attributes::default()),
            Some((first, rest)) => rest
                .iter()
                .all(|r| r.handle.attributes == first.handle.attributes)
                .then(|| first.handle.attributes.clone()),
        };
        let joined = if rtype == RecordType::TXT {
            records
                .iter()
                .map(|record| {
                    let value = Txt::from_data(&read_value(rtype, record)).ok();
                    (record.id.clone(), value)
                })
                .collect()
        } else {
            Vec::new()
        };
        Ok(RecordsRead {
            context: ReadContext {
                zone_id,
                txt,
                inherit,
                joined,
            },
            records: stored,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let inherit = inherited(context, ttl)?;
        let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
        let ttl = if inherit.proxied {
            TTL_AUTOMATIC
        } else {
            // Records read without a stated TTL, which the schema does not allow, are taken as
            // automatic, as the new one is then.
            ttl.resolve(self.ttl).map_or(TTL_AUTOMATIC, write_ttl)
        };
        let type_name = rtype.to_string();
        let (content, priority, fields) = match &encoded {
            Encoded::Content(content) => (Some(content.as_str()), None, None),
            Encoded::WithPriority(content, priority) => {
                (Some(content.as_str()), Some(*priority), None)
            }
            Encoded::Data(fields) => (None, None, Some(fields)),
        };
        let record = NewRecord {
            rtype: &type_name,
            name: name.without_dot(),
            content,
            priority,
            data: fields,
            ttl,
            proxied: inherit.proxied.then_some(true),
            private_routing: inherit.private_routing.then_some(true),
            settings: inherit.settings.as_ref(),
        };
        let written = self.api.create_record(&context.zone_id, &record).await;
        match self.settle(zone, &context.zone_id, written).await? {
            Written::Done => Ok(()),
            Written::NotFound => {
                self.zones.forget(zone);
                Err(vanished())
            }
            // The API documents no refusal for a record that exists already. Observed against
            // the live API of Cloudflare on 2026-12-08 (plain requests): a second create of an
            // identical TXT record and of an identical A record was answered `400`, code 81058,
            // "An identical record already exists.", and one record was left. The client does
            // not read the code: a refused create is followed by a new read (design section
            // 3.5), which tells this case from the others by what it finds: the value found there now
            // was created by another writer after this operation's read, nothing was written,
            // and the repeat of the operation finds it. Otherwise, or when the read fails, the
            // refusal is the error. A refusal is a 4xx answer or a 2xx one whose envelope says
            // `success: false` (`Api::written`).
            Written::Refused(e)
                if rtype == RecordType::DS && ds_without_delegation(&e).is_some() =>
            {
                Err(ds_without_delegation(&e).unwrap_or(e))
            }
            Written::Refused(
                e @ Error::Rejected {
                    status: Some(200..=499),
                    ..
                },
            ) => match self.read_records(zone, name, rtype).await {
                Ok((_, records))
                    if records
                        .iter()
                        .any(|r| read_value_with(rtype, r, context.txt) == *data) =>
                {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the record was created by another writer between the read and the \
                             write",
                        ),
                        maybe_applied: false,
                    })
                }
                _ => Err(e),
            },
            Written::Refused(e) => Err(e),
        }
    }

    async fn update(
        &self,
        zone: &DomainName,
        _name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        record: &Stored<Handle>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        // Every record is enabled (the API has no disabled records), so `update.enable` is
        // never asked for and there is nothing to send for it.
        check_update(record, update)?;
        let encoded = match update.data {
            Some(data) => Some(encode(rtype, data).ok_or_else(not_sendable)?),
            None => None,
        };
        let type_name = rtype.to_string();
        let (content, priority, fields) = match &encoded {
            Some(Encoded::Content(content)) => (Some(content.as_str()), None, None),
            Some(Encoded::WithPriority(content, priority)) => {
                (Some(content.as_str()), Some(*priority), None)
            }
            Some(Encoded::Data(fields)) => (None, None, Some(fields)),
            None => (None, None, None),
        };
        let patch = RecordPatch {
            rtype: &type_name,
            content,
            priority,
            data: fields,
            ttl: update.ttl.map(write_ttl),
        };
        let written = self
            .api
            .update_record(&context.zone_id, &record.handle.id, &patch)
            .await;
        match self.settle(zone, &context.zone_id, written).await? {
            Written::Done => Ok(()),
            Written::NotFound => {
                self.zones.forget(zone);
                Err(vanished())
            }
            Written::Refused(e) => Err(e),
        }
    }

    /// The refusals of the module documentation ("TTL", "Attributes the model does not
    /// carry", "TXT strings kept"), for every request of the plan before the first is sent.
    fn check_plan(
        &self,
        _zone: &DomainName,
        _name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        steps: &[Step<'_, Handle>],
    ) -> Result<(), Error> {
        if rtype == RecordType::TXT && two_cuts_of_one_value(context, steps) {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "two TXT records of the set hold one value in different strings; whether the \
                     provider takes such a pair was not observed",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        steps.iter().try_for_each(|step| match step {
            Step::Create { ttl, .. } => inherited(context, *ttl).map(|_| ()),
            Step::Update { record, update } => check_update(record, update),
            Step::Delete(_) => Ok(()),
        })
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        record: &Stored<Handle>,
    ) -> Result<(), Error> {
        let written = self
            .api
            .delete_record(&context.zone_id, &record.handle.id)
            .await;
        match self.settle(zone, &context.zone_id, written).await? {
            Written::Done => Ok(()),
            // The record is gone, or the zone identifier is (a zone recreated with the record
            // in it). Only a new read under a freshly looked-up zone tells them apart.
            Written::NotFound => {
                self.zones.forget(zone);
                let (_, records) = self.read_records(zone, name, rtype).await?;
                if records
                    .iter()
                    .any(|r| read_value_with(rtype, r, context.txt) == record.data)
                {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the record was found again after its delete was answered \"not \
                             found\"; the zone changed between the read and the delete",
                        ),
                        maybe_applied: false,
                    })
                } else {
                    Ok(())
                }
            }
            Written::Refused(e) => Err(e),
        }
    }
}

/// The attributes a new record with `ttl` takes over, or the refusal: the records read disagree,
/// or they are proxied and an explicit TTL is requested.
fn inherited(context: &ReadContext, ttl: SetTtl) -> Result<&Attributes, Error> {
    let Some(inherit) = &context.inherit else {
        return Err(Error::InvalidInput {
            detail: Detail::constant(
                "the records of the rrset differ in their proxy status, private routing or \
                 settings, so a new record cannot take them over",
            ),
            code: None,
            maybe_applied: false,
        });
    };
    if inherit.proxied && matches!(ttl, SetTtl::Requested(RrsetTtl::Explicit(_))) {
        return Err(proxied_ttl());
    }
    Ok(inherit)
}

/// A change of one record: an explicit TTL cannot be set on a proxied record.
fn check_update(record: &Stored<Handle>, update: &RecordUpdate<'_>) -> Result<(), Error> {
    if matches!(update.ttl, Some(RrsetTtl::Explicit(_))) && record.handle.attributes.proxied {
        return Err(proxied_ttl());
    }
    Ok(())
}

/// A requested explicit TTL for a proxied record.
fn proxied_ttl() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the TTL of a proxied record is automatic at the provider and cannot be set",
        ),
        code: None,
        maybe_applied: false,
    }
}

/// A write addressed a zone or a record that no longer exists: it changed after the read, and
/// nothing was written.
fn vanished() -> Error {
    Error::Conflict {
        detail: Detail::constant(
            "the zone or the record was removed between the read and the write",
        ),
        maybe_applied: false,
    }
}

impl Cloudflare {
    /// The records of `name` and `rtype`, exact match, under the zone cache, with the zone
    /// identifier the read ended with.
    async fn read_records(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<(String, Vec<Record>), Error> {
        let type_name = rtype.to_string();
        let (zone_id, records) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| self.fetch(zone, id, Some(name), Some(&type_name)),
            )
            .await?;
        Ok((zone_id.id, records))
    }

    /// The read phase under the zone cache: the records of the zone `id` (of `name` and of type
    /// `rtype` where given, compared exactly), or `Stale` when the API does not know the zone
    /// (`404`) or refuses a read made with a cached identifier.
    pub(super) async fn fetch(
        &self,
        zone: &DomainName,
        id: ZoneId,
        name: Option<&DomainName>,
        rtype: Option<&str>,
    ) -> Result<Attempt<Vec<Record>>, Error> {
        match self
            .api
            .records(zone, &id.id, name.map(DomainName::without_dot), rtype)
            .await
        {
            // The API's name filter is case-insensitive and may be looser than exact: names and
            // types are compared again here.
            Ok(records) => Ok(Attempt::Done(
                records
                    .into_iter()
                    .filter(|r| rtype.is_none_or(|t| r.rtype == t))
                    .filter(|r| {
                        name.is_none_or(|name| DomainName::parse(&r.name).as_ref() == Ok(name))
                    })
                    .collect(),
            )),
            Err(Error::ZoneNotFound { .. }) => Ok(Attempt::Stale),
            // Observed against the live API of Cloudflare on 2026-12-06 (plain requests,
            // `api.rs`, "Zone identifiers"): a record listing under an identifier the API does
            // not know is answered `403` with code 10000, which the transport maps to
            // `Forbidden`, and so was one under the identifier of a zone created and deleted
            // for the probe. Any refusal of a read made with a cached identifier is therefore
            // treated as possibly stale: the entry is dropped, the zone is looked up by name
            // (no zone: `ZoneNotFound`) and the read repeated once. Reads change nothing, so
            // being wrong costs one lookup and one read; a refusal under a fresh identifier,
            // the same or another, is the error it is, so a token that lost its grant is
            // reported as `Forbidden` and not as a missing zone.
            Err(
                Error::Rejected {
                    status: Some(400..=499),
                    ..
                }
                | Error::Forbidden { .. },
            ) if !id.fresh => Ok(Attempt::Stale),
            Err(e) => Err(e),
        }
    }

    /// `list_rrsets` in the TXT reading `txt`: every record of the zone, all pages, under the
    /// zone-ID cache, grouped by name and type. The TTL of a group is the smallest explicit one,
    /// else automatic.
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
                |id| self.fetch(zone, id, None, None),
            )
            .await?;
        // Grouped by the parsed name (the raw spelling when it does not parse) and the type.
        let mut groups: BTreeMap<(String, String), Group<'_>> = BTreeMap::new();
        for record in &all {
            let name = DomainName::parse(&record.name).ok();
            let key = name
                .as_ref()
                .map_or_else(|| format!("raw {}", record.name), DomainName::to_string);
            groups
                .entry((key, record.rtype.clone()))
                .or_insert_with(|| (name, Vec::new()))
                .1
                .push(record);
        }
        let mut listing = Listing::new_with(zone, txt);
        for ((_, type_name), (name, records)) in groups {
            let ttl = Listing::smallest_ttl(records.iter().map(|r| read_ttl(r)));
            // A type name that maps to no record type is skipped by the listing, whatever the
            // records hold; the content is then never parsed.
            let values = match type_name.parse::<RecordType>() {
                Ok(rtype) => records
                    .iter()
                    .map(|r| read_value_with(rtype, r, txt))
                    .collect(),
                Err(_) => records
                    .iter()
                    .map(|r| RecordData::non_canonical(r.content.as_deref().unwrap_or_default()))
                    .collect(),
            };
            listing.push(name, &type_name, ttl, values);
        }
        listing.finish(ProviderId::Cloudflare)
    }
}
