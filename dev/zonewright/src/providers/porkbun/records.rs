//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, the listing of a zone, and the mapping between the API's record fields and
//! `RecordData`.
//!
//! The native unit is the individual record with an identifier, hence the per-record shape,
//! `Preconditions::ReadThenWrite` and no `atomic_rrset_write`: replacing an rrset is several
//! requests, creates first and deletes last (the record layer decides the order). The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the requests; this file turns them into the API's calls:
//!
//! - read: `GET /dns/retrieve/{domain}`, every record of the domain, matched on the client's
//!   side by fully qualified name and type. The read sees every record at the name, so it tells
//!   the layer whether a CNAME or other data is there (`holds_cname`, `holds_other_data`);
//! - create: `POST /dns/create/{domain}`, sent once, with the name relative to the domain, the
//!   type's fields and the TTL the layer chose. A refusal `DUPLICATE_RECORD`, or
//!   `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD` (observed for a record that exists
//!   already, `api::CREATE_ERROR`), is followed by a new read: the value found there now was
//!   created by another writer after the read, and the result is `Error::Conflict`; otherwise
//!   the refusal is the error;
//! - update: `POST /dns/edit/{domain}/{id}`, sent once, with the whole record: `name`, `type`,
//!   and `content`, `ttl` and `prio` new where they change (a TTL, or the value of a CNAME
//!   replaced in place) and as read otherwise; the record's `notes`, which the model does not
//!   carry, are left out and so kept. `INVALID_RECORD_ID` means the record went away after the
//!   read: nothing was written, `Error::Conflict`, and the caller's repeat reads again;
//! - plan: a requested set in which two values have the same `content` (an MX exchange or an
//!   SRV weight, port and target at two priorities) is refused with `Error::InvalidInput`
//!   before any write: the provider holds one record per name, type and content, and for MX
//!   and SRV the priority is outside `content`. A create whose `content` a record read at the
//!   name has, a change of only the priority of a value, is an edit of that record's `prio`
//!   instead, and the plan's delete of it is then done without a request (observed, see
//!   `PerRecord::create`);
//! - delete: `POST /dns/delete/{domain}/{id}`, repeated by the transport (idempotent). An
//!   `INVALID_RECORD_ID` counts as done only when a new read finds no record with the value at
//!   the name.
//!
//! The calls addressed by name and type (`editByNameType`, `deleteByNameType`) act on every
//! record of a name and type at once and are never used: they would change or delete values the
//! operation did not read as its own.
//!
//! # Fields per type
//!
//! The API carries a value in `content` plus, for MX and SRV, `prio` (the spec's
//! `CreateDnsRequest`). How `content` is spelled per type is taken from these sources:
//!
//! - "spec": <https://porkbun.com/api/json/v3/spec>, version 3.79 (`content` "The record value",
//!   examples `1.2.3.4`; `prio` "Priority for MX and SRV records"; the type list `A, AAAA, MX,
//!   CNAME, ALIAS, TXT, NS, SRV, TLSA, CAA, SSHFP, HTTPS, SVCB, DS`);
//! - "kb": the provider's knowledge base, read 2026-12-07,
//!   <https://kb.porkbun.com/article/109-how-to-create-an-srv-record> (SRV: "Specify the
//!   "Weight", "Port", and "Target". These should all go in the same line with a space in
//!   between each value (e.g. 5 5060 sip.goosehollow.design)", the priority in its own field)
//!   and <https://kb.porkbun.com/article/231-how-to-add-dns-records-on-porkbun> ("The Answer for
//!   a CNAME record must be a fully qualified domain name."; "Answers for MX records can be a
//!   either a fully qualified domain name or an IPv4 address."; "The Answer for NS records needs
//!   to be a fully qualified domain or IPv4 address."). The client writes MX and NS targets as
//!   domain names only, since the record model holds a domain name there (RFC 1035 sections
//!   3.3.9 and 3.3.11); it does not write an IPv4 address as such. A target name whose labels
//!   are all digits, such as `192.0.2.1.`, is a valid domain name and is sent as `192.0.2.1`,
//!   which the provider documents as an IPv4 address answer; what its name servers serve for it
//!   was not observed. Content of that form written by another tool reads as that name;
//! - "dns-update": `src/providers/porkbun.rs` at commit `e1ef020` (lines 555 to 587: host names
//!   without their trailing dot, MX and SRV with `prio`, SRV `content` as "weight port target",
//!   CAA as `flags tag "value"` and TLSA as `usage selector matching hex`, both through
//!   `src/utils.rs` lines 104 to 120 and 173 to 233);
//! - "lego": `providers/dns/porkbun/porkbun.go` at commit `436c8b7`, line 134 (TXT: the value
//!   itself in `content`, `Content: info.Value`);
//! - "observed": the live API, see "TXT content" below.
//!
//! | Type  | Canonical text from the API's fields | Source                |
//! | ----- | ------------------------------------ | --------------------- |
//! | A     | `content`, the address               | spec, dns-update      |
//! | AAAA  | `content`, the address               | spec, dns-update      |
//! | CNAME | `content`, the target (1)            | kb, dns-update        |
//! | NS    | `content`, the name server (1)       | kb, dns-update        |
//! | MX    | `<prio> <content>` (1)               | spec, kb, dns-update  |
//! | SRV   | `<prio> <content>`, `content` "weight port target" (1) | kb, dns-update |
//! | CAA   | `content`, `<flags> <tag> "<value>"` | dns-update            |
//! | TLSA  | `content`, `<usage> <selector> <matching> <hex>` | dns-update |
//! | SSHFP | `content`, `<algorithm> <type> <hex>` | observed |
//! | HTTPS, SVCB | `content`, `<priority> <target> <params>` | observed |
//! | TXT   | `content`, quoted character-strings with escapes (2) | observed |
//!
//! (1) Written without the trailing dot. (2) See "TXT content".
//!
//! Reading: a host name in `content` without a trailing dot is absolute, which is how
//! `RecordData::parse` reads it. Text the parser refuses — an MX without `prio`, a field out of
//! range — is kept as non-canonical data (design section 4.9): listed, compared by text, written
//! back only as it is.
//!
//! Writing stays within what the sources show, and [`RrsetBase::can_send`] refuses everything
//! else with `Error::InvalidInput` before any write:
//!
//! - host names: never with a backslash escape (refused by the API: `a\.b.example.net` as a
//!   CNAME target, observed 2026-12-07); the root only as the exchange of a null MX (`0 .`) and
//!   the target of an SRV "no service" (`0 0 0 .`), written `.` (observed 2026-12-07: `.` with
//!   priority 0 and `0 0 .` were stored and served as the root), not with other numbers, which
//!   were not tried; never an MX exchange or NS target that reads
//!   as an IPv4 address (`192.0.2.1.`): the API refused `192.0.2.1` and `192.0.2.1.` as both
//!   (observed 2026-12-07), although kb article 231 allows an IPv4 address there;
//! - TXT: the values [`sendable_txt`] accepts (see "TXT content");
//! - CAA: any tag, flags 0 to 255, and a non-empty value without `"` and control octets (see
//!   `write_caa`);
//! - SSHFP: the canonical text, the fingerprint in lower case; HTTPS and SVCB: alias and service
//!   mode with at most the parameters `mandatory`, `alpn`, `port` and `ipv4hint` (see
//!   `write_svcb`). Observed in probes of plain requests: `1 1 <40 hex digits>`, `1 . alpn=h2`
//!   and `1 svc.example.net. port=8443` (2026-12-07), `0 svc.example.net.`, `1 .
//!   ipv4hint=192.0.2.1` and `1 svc.example.net. mandatory=port port=8443` (2026-12-08) were
//!   stored as sent and served as those values.
//!
//! The API's only attribute the model does not carry is `notes`; edits leave it out and so keep
//! it, and the layer never rewrites a record it does not change. Per-record TTLs are kept as the
//! layer decides: a write without a TTL leaves every record's own, a write with one sets it on
//! every record (design section 3.6).
//!
//! SOA and the provider's default NS records are not in the API's listing ("SOA records and
//! Porkbun default NS records are excluded", `/dns/retrieve`); the record layer refuses writes to
//! the NS rrset at the apex before any request. ALIAS records are listed but cannot be read
//! alone or written. Observed in probes of plain requests: an ALIAS record
//! `target.example.net` was stored and served as a CNAME at its name (2026-12-07), and one next
//! to an A record was refused with `RECORD_CONFLICT`, "A CNAME cannot coexist with any other
//! record at the same name" (2026-12-08): to the provider an ALIAS is a CNAME, which the client
//! writes as such, and the record layer's rules for a CNAME next to other data do not cover the
//! pseudo-type.
//!
//! DS is written as `content` `<key tag> <algorithm> <digest type> <digest>`, the digest in lower
//! case (`write_ds`), and read from `content` by the record model's DS form, in either case.
//! Observed against the live API of Porkbun on 2026-12-09 (a probe of plain requests): at a name
//! with an NS record that `content` was taken, read by identifier and listed as sent, and served
//! by every name server at once; at a name without one it was refused with `400` and the generic
//! code `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`, as on 2026-12-07. That code names
//! no reason, so the client refuses a DS create at a name where its read finds no NS record,
//! with `Error::InvalidInput` before any write (`ds_without_delegation`); a refusal after all
//! (an NS record deleted by another writer since the read) is the provider's `Error::Rejected`.
//! The record layer refuses a DS at the zone apex before any request.
//!
//! Observed against the live API of Porkbun on 2026-12-07 (`live_porkbun_assumptions`): in a
//! zone delegated to the provider, `/dns/retrieve` listed an NS rrset at the apex of four
//! records `<city>.porkbun.com.` with a TTL of 86400, while the zone's name servers, the ones
//! it is delegated to, are `<city>.ns.porkbun.com.` and serve those at the apex. What the API
//! lists at the apex is therefore not what the name servers serve; the client reads it as
//! listed, and never writes it.
//!
//! Observed against the live API of Porkbun on 2026-12-07 (a probe of plain requests: one
//! record of each type created, the record read back by its identifier and in the listing, and
//! asked at one of the zone's name servers): `name` is stated fully qualified, without a
//! trailing dot and in lower case, a wildcard as `*.<name>`; `content` of AAAA, CNAME, MX and
//! TLSA is stated in lower case (`2001:DB8:0::1` as `2001:db8:0::1`, `Target.Example.NET` as
//! `target.example.net`, the hex of TLSA in lower case), an address is not shortened, and a
//! host name sent with a trailing dot keeps it; `prio` is `"0"` for the types without one;
//! `ttl` is a string, 600 for a create without one; the listing is not in the order of
//! creation, and its answer has no member about pages (`status`, `records`, `requestId`, and
//! `cloudflare`). Every value was served as the canonical text this client reads: host names
//! absolute, SRV `<prio> <weight> <port> <target>`, CAA and TLSA as sent.
//!
//! # TXT content
//!
//! Observed against the live API of Porkbun on 2026-12-07 (plain requests: each content
//! created, the `content` a `/dns/retrieve` stated for the record, and what the zone's name
//! server served for it; the API stated every content exactly as it was sent, except where
//! noted):
//!
//! - Content in double quotes is read by the rules of a zone file (RFC 1035 section 5.1), each
//!   quoted string one character-string: `"quoted words"` was served as `quoted words`, `"part
//!   one" "part two"` as two character-strings, `"a\"b"` as `a"b`, `"a\\b"` as `a\b`,
//!   `"caf\195\169"` and `"café"` (raw UTF-8) as the octets of `café`, `"  lead and trail  "`
//!   and `"two  spaces"` with their spaces.
//! - Content without double quotes is one character-string of its text (split into strings of
//!   at most 255 octets): `plain`, `two words`, `semi;colon k=v`, `a"b` (the quote as it is)
//!   and raw `café` were served as that text. A backslash is an escape there: `a\b` was served
//!   as `ab`, `a\\b` as `a\b`, `caf\195\169` as the octets. Spaces at either end are lost:
//!   ` lead and trail ` was stated and served as `lead and trail`. 300 `x` were served as
//!   strings of 255 and 45 octets.
//! - A probe of 2026-12-07 tried the forms the client did not send before: quoted `\001` and
//!   `\009`, and a raw tab, were served as those control octets; quoted `\200` and `\255`
//!   alone, octets that are not UTF-8, were served as those octets; `\999` was served as the
//!   octet 231 (999 modulo 256), quoted and unquoted; a backslash before another character (`\q`,
//!   `\1` before a letter) was served as that character, and one at the end of unquoted content
//!   was dropped; content that starts with a quote but does not close it (`"abc`) was served as
//!   its text, quote included, and `abc"` as its text; `"a" b "c"` was served as three
//!   character-strings, the bare word one of them; 255 octets unquoted were one string and 256
//!   two, and a quoted string of 256 octets was served as 255 and 1. Refused by the API, with
//!   400 and `CREATE_ERROR_YOUR_DNS_RECORD_MUST_HAVE_AN_ANSWER` or
//!   `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD`: empty content, `""`, and `"abc\"`.
//!
//! So the client writes every TXT value as its canonical text, quoted character-strings of at
//! most 255 octets with `\"`, `\\` and `\DDD`, at both levels (`txt_plain_only` is false).
//! Octets outside printable ASCII go as `\DDD`, not as raw UTF-8: both were observed to serve
//! the same octets, and the escape keeps `content` ASCII and the value's text identical to what
//! the record layer compares. It reads content by the observed rules ([`read_txt`]), so a
//! record another tool wrote in any of the forms above compares by its value. Records the client wrote in earlier versions, a plain value unquoted, read as the
//! same value: an operation that finds the value there writes nothing and leaves them unquoted.
//!
//! Refused with `Error::InvalidInput` before any write ([`sendable_txt`]): an empty value,
//! which the API refuses. Every octet outside printable ASCII goes as `\DDD`, the form observed
//! to be served as the octet (the octet 0 as well: `"a\000b"` was stored and served on
//! 2026-12-08).
//!
//! # TXT strings kept
//!
//! The kept reading (`TxtBoundaries::Kept`, design section 4.4) is offered: `"part one" "part
//! two"` was stored and served as two character-strings, and `"a" b "c"` as three (observed on
//! 2026-12-07). A kept write sends the canonical text of the record, its strings quoted one by
//! one, as a joined write does. A kept read ([`read_txt_strings`]) takes content as the name
//! servers were seen to serve it: in content that starts with a quote, each quoted string and
//! each bare word is a string, a quoted string over 255 octets in cuts of 255 (a quoted string of
//! 256 octets was served as 255 and 1); unquoted content is one string without the spaces at its
//! ends, in cuts of 255 (300 octets were served as 255 and 45, 255 as one); escapes as in the
//! joined reading.
//!
//! Observed against the live API of Porkbun on 2026-12-09 (a probe of plain requests: each
//! content created, read by identifier, listed, and asked at every name server of the zone):
//! `"a" "" "b"` was taken, listed as sent and served as the strings `a`, ``, `b`; three quoted
//! strings of 255 octets were taken, listed as sent and served as three; `"a""b"` was taken and
//! listed verbatim and served as the strings `a`, `b`. So the empty quoted string of
//! `"a" "" "b"` is a string, written and read; two quoted strings with nothing between them are
//! two strings (the client writes one space between strings, so it never sends that spelling).
//! Read as non-canonical data: a bare word over 255 octets in quoted content, whose serving was
//! not observed, and an empty quoted string in any other form (first, last, two in a row, beside
//! a bare word, or with more strings around it after splitting), which the client does not
//! write and no probe tried (decision 149 (7)).
//!
//! Refused with `Error::InvalidInput` after the read and before any write ([`sendable_txt_data`]):
//! a record with an empty string in any form but `"a" "" "b"` (decision 149 (7)): first or last,
//! alone or beside others, two in a row, or more strings around it. Empty content and `""` were
//! refused (observed on 2026-12-07); an empty string first or last beside others was not tried.
//! Refused after the read and before any write as well ([`two_cuts_of_one_value`]): a set in which
//! a record to be created or changed holds the joined value of another record of the set in other
//! strings (`"ab"` and `"a" "b"`), since whether the provider takes such a pair was not observed.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::ZoneListing;
use crate::record::{
    Caa, CharacterStrings, Ds, Mx, RecordData, RecordType, RrsetTtl, Srv, SvcParam, Svcb, Tlsa,
    Ttl, Txt, TxtBoundaries, TxtDialect,
};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored,
};

use super::api::{Created, NewRecord, Record, RecordEdit, Written};
use super::client::Porkbun;

/// The value of TXT `content` (module documentation, "TXT content"), read as the provider's name
/// servers serve it. Content that starts with a double quote is a sequence of tokens separated
/// by whitespace, each a quoted string or a bare word, each one character-string or more; a
/// quoted string without its closing quote makes the whole content read as unquoted content.
/// Unquoted content is one string without the spaces at its ends. In both, `\DDD` is the octet
/// DDD modulo 256, a backslash before any other character is that character, and a backslash at
/// the end is dropped. `None` only for data longer than a TXT value holds.
// Observed against the live API of Porkbun on 2026-12-07 (probes of plain requests, the content
// created, stated back and asked at the zone's name servers): unquoted `a\b` was served as `ab`,
// `a\\b` as `a\b`, `a\qb` as `aqb`, `a\1b` as `a1b`, `a\999b` as the octets `a`, 231, `b`,
// `a\` as `a`, `caf\195\169` as the octets of `café`, `"abc` (no closing quote) as `"abc`,
// `abc"` as `abc"`, and ` lead and trail ` was stored trimmed; quoted `"a" b "c"` was served as
// the three strings `a`, `b`, `c`, `"a\qb"` as `aqb`, `"a\999b"` as `a`, 231, `b`.
pub(super) fn read_txt(content: &str) -> Option<Txt> {
    if content.trim_start().starts_with('"')
        && let Some(data) = read_tokens(content.as_bytes())
    {
        return Txt::new(data).ok();
    }
    let (data, _) = unescape(content.trim_matches(' ').as_bytes(), None);
    Txt::new(data).ok()
}

/// Quoted strings and bare words separated by whitespace, concatenated; `None` when a quoted
/// string has no closing quote.
fn read_tokens(rest: &[u8]) -> Option<Vec<u8>> {
    Some(
        tokens(rest)?
            .into_iter()
            .flat_map(|(data, _)| data)
            .collect(),
    )
}

/// Quoted strings and bare words separated by whitespace, each with its escapes read and
/// whether it was quoted; `None` when a quoted string has no closing quote.
fn tokens(mut rest: &[u8]) -> Option<Vec<(Vec<u8>, bool)>> {
    let mut out = Vec::new();
    loop {
        let Some(start) = rest.iter().position(|b| !b.is_ascii_whitespace()) else {
            return Some(out);
        };
        let token = rest.get(start..)?;
        if let Some(quoted) = token.strip_prefix(b"\"") {
            let (data, used) = unescape(quoted, Some(b'"'));
            // The closing quote must be there.
            let after = quoted.get(used..)?;
            let after = after.strip_prefix(b"\"")?;
            out.push((data, true));
            rest = after;
        } else {
            let end = token
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(token.len());
            let (word, after) = token.split_at(end);
            out.push((unescape(word, None).0, false));
            rest = after;
        }
    }
}

/// The strings of TXT `content` as the provider's name servers serve them (module
/// documentation, "TXT strings kept"); `None` for a form whose serving was not observed (an
/// empty quoted string in any form but `"a" "" "b"`, the one the client writes; a bare word over
/// 255 octets in quoted content) and for data longer than a TXT record holds.
// Observed against the live API of Porkbun on 2026-12-07 (module documentation, "TXT content"):
// `"part one" "part two"` served as two strings, `"a" b "c"` as three, a quoted string of 256
// octets as 255 and 1, 300 octets unquoted as 255 and 45, 255 unquoted as one. On 2026-12-09:
// `"a" "" "b"` served as `a`, ``, `b`; `"a""b"` listed as sent and served as `a`, `b`; three
// quoted strings of 255 octets served as three.
pub(super) fn read_txt_strings(content: &str) -> Option<CharacterStrings> {
    let cut = |data: &[u8]| -> Vec<Vec<u8>> { data.chunks(255).map(<[u8]>::to_vec).collect() };
    let mut strings: Vec<Vec<u8>> = Vec::new();
    match tokens(content.as_bytes()).filter(|_| content.trim_start().starts_with('"')) {
        Some(tokens) => {
            let all_quoted = tokens.iter().all(|(_, quoted)| *quoted);
            for (data, quoted) in tokens {
                if !quoted && data.len() > 255 {
                    return None;
                }
                if data.is_empty() {
                    // The observed form has only quoted strings. Its shape is checked after
                    // any overlong strings have been split.
                    if !all_quoted {
                        return None;
                    }
                    strings.push(data);
                    continue;
                }
                strings.extend(cut(&data));
            }
        }
        None => {
            let (data, _) = unescape(content.trim_matches(' ').as_bytes(), None);
            strings.extend(cut(&data));
        }
    }
    if !sendable_txt_strings(&strings) {
        return None;
    }
    CharacterStrings::new(strings).ok()
}

/// Decodes the escapes of `bytes` up to an unescaped `end` (or the end of `bytes`): `\DDD` is
/// the octet DDD modulo 256, a backslash before any other octet is that octet, a backslash at the
/// end is dropped. Returns the data and the number of octets read.
fn unescape(bytes: &[u8], end: Option<u8>) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(bytes.len());
    let mut pos = 0usize;
    while let Some(&b) = bytes.get(pos) {
        if Some(b) == end {
            break;
        }
        if b != b'\\' {
            out.push(b);
            pos += 1;
            continue;
        }
        let three = bytes
            .get(pos + 1..pos + 4)
            .filter(|digits| digits.iter().all(u8::is_ascii_digit));
        match (three, bytes.get(pos + 1)) {
            (Some(digits), _) => {
                let value = digits
                    .iter()
                    .fold(0u16, |acc, d| acc * 10 + u16::from(d - b'0'));
                out.push(u8::try_from(value % 256).unwrap_or_default());
                pos += 4;
            }
            // The other octets of a multi-octet character follow as literals.
            (None, Some(&other)) => {
                out.push(other);
                pos += 2;
            }
            (None, None) => pos += 1,
        }
    }
    (out, pos)
}

/// Whether the client sends `value` (module documentation, "TXT content"): not empty, which
/// the provider refuses.
// Observed against the live API of Porkbun on 2026-12-08 (a probe of plain requests): `"a\000b"`
// was stored as sent and served with the octet 0.
pub(super) fn sendable_txt(value: &Txt) -> bool {
    !value.as_bytes().is_empty()
}

/// Whether the client sends TXT `data` of either reading (module documentation, "TXT strings
/// kept"): no string is empty, or the strings are the one form seen with an empty string, three
/// with the empty one in the middle (`"a" "" "b"`; decision 149 (7)). For a value of the joined
/// reading that is [`sendable_txt`]: its strings are 255-octet cuts and a last one that is empty
/// only for the empty value.
// Observed against the live API of Porkbun on 2026-12-09 (a probe of plain requests): `"a" ""
// "b"` was taken, listed as sent and served as three strings; an empty string first or last was
// not tried, and empty content and `""` were refused (2026-12-07).
fn sendable_txt_data(data: &RecordData) -> bool {
    CharacterStrings::from_data(data).is_ok_and(|strings| sendable_txt_strings(strings.strings()))
}

/// The supported shapes after quoted strings have been split into DNS character-strings.
fn sendable_txt_strings(strings: &[Vec<u8>]) -> bool {
    match strings {
        [a, empty, b] if empty.is_empty() => !a.is_empty() && !b.is_empty(),
        strings => !strings.is_empty() && strings.iter().all(|s| !s.is_empty()),
    }
}

/// The refusal of a TXT value the client does not send.
pub(super) fn unsendable_txt() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider refuses an empty TXT value"),
        code: None,
        maybe_applied: false,
    }
}

/// `content` for a TXT value: its canonical text, quoted character-strings of at most 255
/// octets with escapes; `None` for a value the client does not send.
pub(super) fn write_txt(value: &Txt) -> Option<String> {
    sendable_txt(value)
        .then(|| TxtDialect::Presentation.write(value))
        .flatten()
}

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API returned it, in the TXT reading `txt`: [`read_record`] except for TXT in
/// the kept reading ([`read_txt_strings`]; non-canonical where that reads nothing).
pub(super) fn read_record_with(
    rtype: RecordType,
    record: &Record,
    txt: TxtBoundaries,
) -> RecordData {
    if rtype != RecordType::TXT || txt == TxtBoundaries::Joined {
        return read_record(rtype, record);
    }
    let content = record.content.as_deref().unwrap_or_default();
    read_txt_strings(content)
        .and_then(|strings| strings.to_data().ok())
        .unwrap_or_else(|| RecordData::non_canonical(content))
}

/// A value as the API returned it: canonical where the type's fields parse, non-canonical
/// otherwise (see the module documentation).
pub(super) fn read_record(rtype: RecordType, record: &Record) -> RecordData {
    let content = record.content.as_deref().unwrap_or_default();
    match rtype {
        // MX: `prio` and the exchange. SRV: `prio` and "weight port target" (kb article 109;
        // dns-update porkbun.rs lines 416 to 435).
        RecordType::MX | RecordType::SRV => match record.prio() {
            Some(prio) => RecordData::from_provider(
                rtype,
                &format!("{prio} {content}"),
                None,
                TxtDialect::Presentation,
            ),
            None => RecordData::non_canonical(content),
        },
        RecordType::TXT => read_txt(content)
            .and_then(|value| value.to_data().ok())
            .unwrap_or_else(|| RecordData::non_canonical(content)),
        // The TXT rule passed here is never used: TXT is read above.
        _ => RecordData::from_provider(rtype, content, None, TxtDialect::Presentation),
    }
}

// ---- Writing -------------------------------------------------------------------------------------

/// A value as the API takes it: `content` and, for MX and SRV, `prio`.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Encoded {
    /// The `content` field.
    pub(super) content: String,
    /// MX preference or SRV priority.
    pub(super) prio: Option<u16>,
}

impl Encoded {
    fn content(content: String) -> Encoded {
        Encoded {
            content,
            prio: None,
        }
    }
}

/// The API's fields for a canonical value of `rtype`, or `None` when the client cannot send it
/// (see the module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Encoded> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        // The canonical address. Source: the spec's create example (`"type":"A"`,
        // `"content":"1.2.3.4"`); dns-update porkbun.rs lines 558 and 559.
        RecordType::A | RecordType::AAAA => Some(Encoded::content(data.as_str().to_owned())),
        // The target without its trailing dot. Source: dns-update porkbun.rs lines 560 to 565.
        RecordType::CNAME => TargetName::parse(data.as_str())
            .ok()
            .and_then(|target| host(&target))
            .map(Encoded::content),
        RecordType::NS => TargetName::parse(data.as_str())
            .ok()
            .filter(|target| !like_address(target))
            .and_then(|target| host(&target))
            .map(Encoded::content),
        // Source: dns-update porkbun.rs lines 566 to 569; kb article 231 (an IPv4 address,
        // which the article also allows, is not written: see the module documentation). The
        // root, a null MX (`0 .`), as `.` (observed, module documentation).
        RecordType::MX => {
            let mx = Mx::from_data(data).ok()?;
            if like_address(&mx.exchange) {
                return None;
            }
            Some(Encoded {
                prio: Some(mx.preference),
                ..Encoded::content(host_or_root(&mx.exchange, mx.preference == 0)?)
            })
        }
        // Source: kb article 109; dns-update porkbun.rs lines 571 to 579. The root, "no
        // service" (`0 0 0 .`), as `.` (observed, module documentation).
        RecordType::SRV => {
            let srv = Srv::from_data(data).ok()?;
            let no_service = srv.priority == 0 && srv.weight == 0 && srv.port == 0;
            Some(Encoded {
                prio: Some(srv.priority),
                ..Encoded::content(format!(
                    "{} {} {}",
                    srv.weight,
                    srv.port,
                    host_or_root(&srv.target, no_service)?
                ))
            })
        }
        // The canonical text with the fingerprint in lower case, the form the probe sent.
        RecordType::SSHFP => Some(Encoded::content(data.as_str().to_ascii_lowercase())),
        RecordType::HTTPS | RecordType::SVCB => write_svcb(data),
        RecordType::CAA => write_caa(data),
        RecordType::TLSA => write_tlsa(data),
        // The canonical text, which spells the record's strings in either reading. Observed
        // against the live API of Porkbun on 2026-12-07 (module documentation, "TXT content" and
        // "TXT strings kept").
        RecordType::TXT => (Txt::from_data(data).is_ok() && sendable_txt_data(data))
            .then(|| Encoded::content(data.as_str().to_owned())),
        RecordType::DS => write_ds(data),
        _ => None,
    }
}

/// DS: `content` `<key tag> <algorithm> <digest type> <digest>`, the digest in lower-case hex.
// Source: the spec's type list (`DS`) and `content` "The record value". Observed against the live
// API of Porkbun on 2026-12-09 (a probe of plain requests): `content` `12345 13 2 <hex in lower
// case>` at a name with an NS record was taken, read by identifier and listed as sent (the digest
// in lower case), and served by every name server (with the digest in upper case, as a name
// server spells it); at a name without one it was refused ([`ds_without_delegation`]).
fn write_ds(data: &RecordData) -> Option<Encoded> {
    let ds = Ds::from_data(data).ok()?;
    let digest: String = ds.digest.iter().map(|b| format!("{b:02x}")).collect();
    Some(Encoded::content(format!(
        "{} {} {} {digest}",
        ds.key_tag, ds.algorithm, ds.digest_type
    )))
}

/// CAA: `<flags> <tag> "<value>"` in `content`.
// Source: dns-update porkbun.rs lines 583 to 585 (`caa.to_string()`) and `src/utils.rs` lines
// 173 to 233 (the flags, the tag and the quoted value).
// Observed against the live API of Porkbun on 2026-12-07 (a probe of plain requests): values
// with `;`, with spaces and with a backslash written as `\\` were stored as sent and served as
// the value; a double quote written as `\"` was stored as sent but served without it
// (`ca\"example` as `caexample`), so a value with a double quote is not sent. Tags: `issue`,
// `issuewild`, `iodef` (dns-update `src/utils.rs` lines 133 to 172), `issuemail` and
// `contactemail` (2026-12-07) and `issuevmc` (2026-12-08) were all stored as sent and served;
// no tag was refused, so the client sends any tag the record model holds. Observed on
// 2026-12-08: `caf\195\169` and raw `café` in the value were served as the octets of `café`,
// so octets above 0x7E go as `\DDD`. An empty value and control octets were not tried.
fn write_caa(data: &RecordData) -> Option<Encoded> {
    let caa = Caa::from_data(data).ok()?;
    let sendable = !caa.value.is_empty()
        && caa
            .value
            .iter()
            .all(|&b| b >= 0x20 && b != 0x7f && b != b'"');
    if !sendable {
        return None;
    }
    let mut value = String::with_capacity(caa.value.len());
    for &b in &caa.value {
        match b {
            b'\\' => value.push_str("\\\\"),
            0x20..=0x7e => value.push(char::from(b)),
            _ => value.push_str(&format!("\\{b:03}")),
        }
    }
    Some(Encoded::content(format!(
        "{} {} \"{value}\"",
        caa.flags, caa.tag
    )))
}

/// TLSA: `<usage> <selector> <matching type> <hex>` in `content`, the data in lowercase hex.
// Source: dns-update porkbun.rs lines 580 to 582 (`tlsa.to_string()`) and `src/utils.rs` lines
// 104 to 120.
fn write_tlsa(data: &RecordData) -> Option<Encoded> {
    let tlsa = Tlsa::from_data(data).ok()?;
    let mut hex = String::with_capacity(tlsa.data.len() * 2);
    for byte in &tlsa.data {
        hex.push_str(&format!("{byte:02x}"));
    }
    Some(Encoded::content(format!(
        "{} {} {} {hex}",
        tlsa.usage, tlsa.selector, tlsa.matching_type
    )))
}

/// HTTPS and SVCB in the form the probes sent and the provider stored and served (module
/// documentation): `<priority> <target> [<param>...]`, the target as canonical text (`.` or a
/// name with its trailing dot), alias mode included, with the parameters `mandatory`, `alpn`
/// (identifiers of lower-case letters, digits and `-`, written without quotes), `port` and
/// `ipv4hint`. `None` for any other value: the other parameters were not tried.
fn write_svcb(data: &RecordData) -> Option<Encoded> {
    let svcb = Svcb::from_data(data).ok()?;
    if svcb.target.as_str().contains('\\') {
        return None;
    }
    let mut content = format!("{} {}", svcb.priority, svcb.target);
    for param in &svcb.params {
        match param {
            SvcParam::Alpn(ids) => {
                let plain = |id: &Vec<u8>| {
                    !id.is_empty()
                        && id
                            .iter()
                            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                };
                if ids.is_empty() || !ids.iter().all(plain) {
                    return None;
                }
                let ids: Vec<String> = ids
                    .iter()
                    .map(|id| String::from_utf8_lossy(id).into_owned())
                    .collect();
                content.push_str(&format!(" alpn={}", ids.join(",")));
            }
            SvcParam::Port(port) => content.push_str(&format!(" port={port}")),
            SvcParam::Ipv4Hint(addrs) if !addrs.is_empty() => {
                let addrs: Vec<String> = addrs.iter().map(ToString::to_string).collect();
                content.push_str(&format!(" ipv4hint={}", addrs.join(",")));
            }
            SvcParam::Mandatory(keys) if !keys.is_empty() => {
                let names = keys
                    .iter()
                    .map(|key| match key {
                        1 => Some("alpn"),
                        3 => Some("port"),
                        4 => Some("ipv4hint"),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()?;
                content.push_str(&format!(" mandatory={}", names.join(",")));
            }
            _ => return None,
        }
    }
    Some(Encoded::content(content))
}

/// True for a host name that reads as an IPv4 address without its trailing dot
/// (`192.0.2.1.`): the provider refuses such an MX exchange or NS target (module
/// documentation).
fn like_address(name: &TargetName) -> bool {
    let text = name.as_str();
    text.strip_suffix('.')
        .unwrap_or(text)
        .parse::<std::net::Ipv4Addr>()
        .is_ok()
}

/// [`host`], and `.` for the root when `root_allowed`: in the observed forms only, a null MX
/// (`0 .`) and an SRV "no service" (`0 0 0 .`; module documentation).
fn host_or_root(name: &TargetName, root_allowed: bool) -> Option<String> {
    if name.is_root() && root_allowed {
        Some(".".to_owned())
    } else {
        host(name)
    }
}

/// A host name as `content`: without its trailing dot; `None` for the root and for a name whose
/// canonical text needs a backslash escape.
fn host(name: &TargetName) -> Option<String> {
    let text = name.as_str();
    if name.is_root() || text.contains('\\') {
        return None;
    }
    Some(text.strip_suffix('.').unwrap_or(text).to_owned())
}

/// The owner name as the API takes it: relative to the domain, empty for the apex.
// Source: the spec, `CreateDnsRequest.name`: "Subdomain for the record (e.g. 'www', '*' for
// wildcard, blank for root). Do not include the domain name itself."
pub(super) fn relative<'a>(name: &'a DomainName, zone: &DomainName) -> Result<&'a str, Error> {
    name.relative_to(zone)
        .ok_or_else(|| Error::name_outside_zone(name.clone(), zone.clone()))
}

/// The TTL a create carries: the requested or existing number, else the client's setting. In
/// this model the provider has no "no TTL of its own" (`provider_default_ttl` is `Absent`), so a
/// TTL the read did not state is the client's setting, never left out (design section 3.6):
/// without `ttl` the provider would apply the account's minimum.
pub(super) fn create_ttl(ttl: Option<RrsetTtl>, setting: u32) -> u32 {
    ttl.and_then(RrsetTtl::explicit)
        .map_or(setting, Ttl::as_secs)
}

// ---- The record layer ----------------------------------------------------------------------------

impl RrsetBase for Porkbun {
    fn provider(&self) -> ProviderId {
        ProviderId::Porkbun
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

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant("the provider's encoding of this record data is not established"),
        code: None,
        maybe_applied: false,
    }
}

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

/// One record as read: what an edit writes back unchanged and a delete names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Handle {
    /// The identifier, when the listing states one.
    id: Option<u64>,
    /// `content` as read.
    content: Option<String>,
    /// `ttl` as read, when the listing states one the model can hold.
    ttl: Option<u32>,
    /// `prio` as read, when the listing states one.
    prio: Option<u16>,
}

/// What the read hands to every write: what else is at the name, the `content` of every record
/// of the operation's type there and the record identified by each, and the records the
/// operation changed in place (a priority change, see [`PerRecord::create`]).
#[derive(Clone, Debug)]
pub(crate) struct ReadContext {
    neighbors: Neighbors,
    /// An NS record is listed at the name ([`ds_without_delegation`]).
    delegation: bool,
    contents: Vec<String>,
    /// The identifier of the record read with each `content`.
    ids: Vec<(String, Option<u64>)>,
    /// Records an earlier create of this operation changed in place: their delete is done.
    edited: Arc<Mutex<Vec<u64>>>,
    /// The TXT reading of the read, in which a later read of the operation compares.
    txt: TxtBoundaries,
}

/// The refusal of a DS record at a name without an NS record, before any write.
// Observed against the live API of Porkbun on 2026-12-09 (a probe of plain requests): a DS
// created at a name without an NS record was refused with `400` and the generic code
// `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD` ("Create error: We were unable to create
// the DNS record."), as on 2026-12-07; after an NS record at the name the same DS was taken. The
// code names no reason, so the client refuses such a create itself: its read lists every record
// at the name.
fn ds_without_delegation() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "a DS rrset is written only at a delegation: the provider requires an NS rrset at the \
             same name",
        ),
        code: None,
        maybe_applied: false,
    }
}

/// The identifier of a record the layer wants to change or delete.
fn identifier(record: &Stored<Handle>) -> Result<u64, Error> {
    record
        .handle
        .id
        .ok_or_else(|| protocol("the provider lists the record without an identifier"))
}

/// Whether TXT content created or changed (`created`, `changed`) holds the joined value of another
/// record of the set (`kept`, the others created or changed) in other strings (module
/// documentation, "TXT strings kept"). The provider refuses a second record of the same content
/// ([`same_content_twice`]); whether it takes two records of one joined value in different strings
/// was not observed, and a plan it refused after its first create would be left half-applied.
fn two_cuts_of_one_value(kept: &[String], created: &[String], changed: &[String]) -> bool {
    let staying: Vec<Option<Txt>> = kept.iter().map(|content| read_txt(content)).collect();
    let new: Vec<Option<Txt>> = created
        .iter()
        .chain(changed)
        .map(|content| read_txt(content))
        .collect();
    new.iter().enumerate().any(|(i, value)| {
        value.is_some()
            && (staying.contains(value)
                || new
                    .iter()
                    .enumerate()
                    .any(|(j, other)| i != j && other == value))
    })
}

/// The refusal of a requested set that holds two values with the same `content` (an MX
/// exchange or an SRV weight, port and target at two priorities): the provider holds one record
/// per name, type and content, so no order of requests writes it.
// Source: the spec, "Error codes", `DUPLICATE_RECORD`: "A record with this exact name, type and
// content already exists, so nothing was created." For MX and SRV the priority is not part of
// `content` (`CreateDnsRequest.prio`). Observed against the live API of Porkbun on 2026-12-07
// (a probe of plain requests): a second MX record with the exchange of the first and another
// priority was refused with `DUPLICATE_RECORD` and the first record's `existingId`; a second
// TXT record with the content of the first was refused with
// `CREATE_ERROR_WE_WERE_UNABLE_TO_CREATE_THE_DNS_RECORD` (`api::CREATE_ERROR`).
fn same_content_twice() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider holds one record per name, type and content, and the priority of an \
             MX or SRV value is not part of its content: a set with the same exchange or target \
             at two priorities cannot be written",
        ),
        code: None,
        maybe_applied: false,
    }
}

impl Porkbun {
    /// The records of `name` and type `rtype` of the domain, the types of the other records at
    /// the name, and whether an NS record is there (a delegation, which a DS record needs).
    pub(super) async fn records_at(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<(Vec<Record>, Neighbors, bool), Error> {
        let mut matching = Vec::new();
        let mut others = Vec::new();
        for record in self.api.records(zone).await? {
            if record.owner(zone).as_ref() != Some(name) {
                continue;
            }
            match record.record_type() {
                Some(stated) if stated == rtype => matching.push(record),
                stated => others.push(stated),
            }
        }
        let delegation = rtype == RecordType::NS || others.contains(&Some(RecordType::NS));
        // The listing holds every record of the domain the API lists, and the API documents
        // no disabled record: the other records are all the data at the name besides this type.
        Ok((matching, Neighbors::of(rtype, others), delegation))
    }
}

impl PerRecord for Porkbun {
    /// The record as read.
    type Handle = Handle;
    /// The domain's name is the key of every path; the read carries what else is at the name and
    /// the `content` of the records of the type.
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
        let (records, neighbors, delegation) = self.records_at(zone, name, rtype).await?;
        let contents = records.iter().filter_map(|r| r.content.clone()).collect();
        let ids = records
            .iter()
            .filter_map(|r| r.content.clone().map(|content| (content, r.id())))
            .collect();
        let records = records
            .iter()
            .map(|record| Stored {
                data: read_record_with(rtype, record, txt),
                // The API documents no disabled records.
                enabled: true,
                ttl: record.ttl(),
                handle: Handle {
                    id: record.id(),
                    content: record.content.clone(),
                    ttl: record.ttl().and_then(RrsetTtl::explicit).map(Ttl::as_secs),
                    prio: record.prio().and_then(|p| u16::try_from(p).ok()),
                },
            })
            .collect();
        Ok(RecordsRead {
            context: ReadContext {
                neighbors,
                delegation,
                contents,
                ids,
                edited: Arc::new(Mutex::new(Vec::new())),
                txt,
            },
            records,
        })
    }

    /// Refuses, before any write, a plan with a create the provider would refuse as a duplicate
    /// (see [`same_content`]), and one that creates a DS record at a name without an NS record
    /// ([`ds_without_delegation`]).
    fn check_plan(
        &self,
        _zone: &DomainName,
        _name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        steps: &[Step<'_, Handle>],
    ) -> Result<(), Error> {
        if rtype == RecordType::DS
            && !context.delegation
            && steps.iter().any(|step| matches!(step, Step::Create { .. }))
        {
            return Err(ds_without_delegation());
        }
        // The `content` of every record the set will hold: those read and kept, those created,
        // those changed in place.
        let mut kept: Vec<String> = context.contents.clone();
        let mut created: Vec<String> = Vec::new();
        let mut changed: Vec<String> = Vec::new();
        let mut drop_kept = |old: &Option<String>| {
            if let Some(position) = old.as_ref().and_then(|c| kept.iter().position(|k| k == c)) {
                kept.remove(position);
            }
        };
        for step in steps {
            match step {
                Step::Create { data, .. } => {
                    created.push(encode(rtype, data).ok_or_else(not_sendable)?.content);
                }
                Step::Delete(record) => drop_kept(&record.handle.content),
                Step::Update { record, update } => {
                    if let Some(data) = update.data {
                        drop_kept(&record.handle.content);
                        changed.push(encode(rtype, data).ok_or_else(not_sendable)?.content);
                    }
                }
            }
        }
        let mut requested: Vec<&String> = kept.iter().chain(&created).chain(&changed).collect();
        requested.sort();
        if requested.windows(2).any(|pair| pair.first() == pair.get(1)) {
            return Err(same_content_twice());
        }
        if rtype == RecordType::TXT && two_cuts_of_one_value(&kept, &created, &changed) {
            return Err(Error::InvalidInput {
                detail: Detail::constant(
                    "two TXT records of the set hold one value in different strings; whether the \
                     provider takes such a pair was not observed",
                ),
                code: None,
                maybe_applied: false,
            });
        }
        // A create whose `content` a record read has is a change of only the priority of an MX
        // or SRV value: that record is deleted by the plan (it is not kept, or the set would hold
        // the content twice), and `create` changes it in place instead.
        Ok(())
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
        let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
        let type_name = rtype.to_string();
        let ttl = create_ttl(
            ttl.resolve(RrsetTtl::Explicit(Ttl::clamped(self.ttl))),
            self.ttl,
        );
        // A record read with this `content`, which the plan deletes (`check_plan`): only the
        // priority of an MX or SRV value changes. The provider holds one record per name, type
        // and content, so a create would be refused; the record is edited in place, and its
        // delete later in the plan is then done.
        // Observed against the live API of Porkbun on 2026-12-07 (a probe of plain requests): a
        // second MX record with the exchange of the first was refused with `DUPLICATE_RECORD`,
        // and an edit of the first with only a new `prio` was taken and served with it.
        if let Some((_, id)) = context.ids.iter().find(|(c, _)| *c == encoded.content) {
            let id =
                id.ok_or_else(|| protocol("the provider lists the record without an identifier"))?;
            let edit = RecordEdit {
                name: relative(name, zone)?,
                rtype: &type_name,
                content: &encoded.content,
                ttl: Some(ttl),
                prio: encoded.prio,
            };
            return match self.api.edit(zone, id, &edit).await? {
                Written::Done => {
                    context
                        .edited
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(id);
                    Ok(())
                }
                Written::Gone => Err(Error::Conflict {
                    detail: Detail::constant(
                        "the record was removed between the read and the change of its priority",
                    ),
                    maybe_applied: false,
                }),
            };
        }
        let record = NewRecord {
            name: relative(name, zone)?,
            rtype: &type_name,
            content: &encoded.content,
            ttl,
            prio: encoded.prio,
        };
        match self.api.create(zone, &record).await? {
            Created::Done => Ok(()),
            Created::Duplicate(refusal) => {
                // "A record with this exact name, type and content already exists" (or the code
                // observed for it, `api::CREATE_ERROR`): it was not there when the operation
                // read the name. Only a new read shows whether it is
                // the value asked for (created by another writer since) or something the
                // provider compares differently.
                let now = self.read_with(zone, name, rtype, context.txt).await?;
                if now.records.iter().any(|r| r.data == *data) {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the value was created by another writer after the read",
                        ),
                        maybe_applied: false,
                    })
                } else {
                    Err(refusal)
                }
            }
        }
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &ReadContext,
        record: &Stored<Handle>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable {
            // Every record this client reads is enabled, so the layer never asks for this.
            return Err(protocol("the provider has no disabled records to enable"));
        }
        let id = identifier(record)?;
        // The whole record goes out (`api::RecordEdit`): the new value or the one read, and so
        // for the TTL and the priority.
        let (content, prio) =
            match update.data {
                Some(data) => {
                    let encoded = encode(rtype, data).ok_or_else(not_sendable)?;
                    (encoded.content, encoded.prio)
                }
                None => (
                    record.handle.content.clone().ok_or_else(|| {
                        protocol("the provider lists the record without its value")
                    })?,
                    record.handle.prio,
                ),
            };
        let prioritized = matches!(rtype, RecordType::MX | RecordType::SRV);
        if prioritized && prio.is_none() {
            return Err(protocol(
                "the provider lists the record without a usable priority, so it cannot be \
                 written back",
            ));
        }
        let type_name = rtype.to_string();
        let edit = RecordEdit {
            name: relative(name, zone)?,
            rtype: &type_name,
            content: &content,
            ttl: update
                .ttl
                .and_then(RrsetTtl::explicit)
                .map(Ttl::as_secs)
                .or(record.handle.ttl),
            prio: if prioritized { prio } else { None },
        };
        match self.api.edit(zone, id, &edit).await? {
            Written::Done => Ok(()),
            // The record, or the domain, went away after the read; nothing was written.
            Written::Gone => Err(Error::Conflict {
                detail: Detail::constant("the record was removed between the read and the update"),
                maybe_applied: false,
            }),
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        record: &Stored<Handle>,
    ) -> Result<(), Error> {
        let id = identifier(record)?;
        // Changed in place by a create of this operation (a priority change): it holds a
        // requested value now.
        if context
            .edited
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&id)
        {
            return Ok(());
        }
        match self.api.delete(zone, id).await? {
            Written::Done => Ok(()),
            // The record is gone, or the domain is and was created again with the value under
            // a new identifier. Only a new read tells them apart (the record layer's rule for a
            // per-record API, design sections 3.5 and 3.8).
            Written::Gone => {
                let now = self.read_with(zone, name, rtype, context.txt).await?;
                if now.records.iter().any(|r| r.data == record.data) {
                    Err(Error::Conflict {
                        detail: Detail::constant(
                            "the record was found again after its delete was answered \"not \
                             found\"; the domain changed between the read and the delete",
                        ),
                        maybe_applied: false,
                    })
                } else {
                    Ok(())
                }
            }
        }
    }

    fn holds_cname(&self, _rtype: RecordType, context: &ReadContext) -> Option<bool> {
        context.neighbors.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &ReadContext) -> Option<bool> {
        context.neighbors.holds_other_data()
    }
}

// ---- Listing -------------------------------------------------------------------------------------

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
}

impl Porkbun {
    /// `list_rrsets` in the TXT reading `txt`: every record of the domain, grouped by owner name
    /// and type.
    pub(super) async fn list_zone(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        rrsets::check_list_with(self, zone, txt)?;
        let all = self.api.records(zone).await?;
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for record in &all {
            let stated = record.name.as_deref().unwrap_or_default();
            let name = record.owner(zone);
            let type_stated = record.rtype.as_deref().unwrap_or_default();
            let rtype = record.record_type();
            // Spellings of one name or type that mean the same land in one group.
            let key = (
                name.as_ref()
                    .map_or_else(|| format!("raw:{stated}"), |n| n.as_str().to_owned()),
                rtype.map_or_else(|| format!("raw:{type_stated}"), |t| t.to_string()),
            );
            let data = match rtype {
                Some(rtype) => read_record_with(rtype, record, txt),
                // A type name that maps to no record type is skipped by the listing whatever
                // the record holds; the data is then never parsed.
                None => RecordData::non_canonical(record.content.as_deref().unwrap_or_default()),
            };
            let group = groups.entry(key).or_insert_with(|| Group {
                name,
                type_name: rtype.map_or_else(|| type_stated.to_owned(), |t| t.to_string()),
                ttl: None,
                records: Vec::new(),
            });
            // The smallest TTL of the set (design section 3.6, `TtlSupport::PerRecord`).
            group.ttl = Listing::smallest_ttl([group.ttl, record.ttl()]);
            group.records.push(data);
        }
        let mut listing = Listing::new_with(zone, txt);
        for group in groups.into_values() {
            listing.push(group.name, &group.type_name, group.ttl, group.records);
        }
        listing.finish(ProviderId::Porkbun)
    }
}

#[cfg(test)]
mod tests {
    use super::{Encoded, encode, read_record, read_txt_strings};
    use crate::providers::porkbun::api::Record;
    use crate::record::{RecordData, RecordType, TxtDialect};

    /// The kept reading of TXT content: where the content is zone-file text the core's provider
    /// reading takes (`RecordData::from_provider_kept`), the client reads the same strings; where
    /// the provider serves otherwise (bare words between quoted strings, cuts of 255, `\999`,
    /// unquoted text, a quote that never closes), the client reads what it serves; forms whose
    /// serving was not observed read as nothing.
    #[test]
    fn kept_strings_follow_the_provider() {
        for content in [
            r#""part one" "part two""#,
            r#""a\"b" "c\\d""#,
            r#""caf\195\169""#,
        ] {
            let ours = read_txt_strings(content).unwrap().to_data().unwrap();
            let core = RecordData::from_provider_kept(
                RecordType::TXT,
                content,
                None,
                TxtDialect::Presentation,
            );
            assert!(core.is_canonical(), "{content}");
            assert_eq!(ours, core, "{content}");
        }
        let strings = |content: &str| read_txt_strings(content).map(|s| s.strings().to_vec());
        let x = |n: usize| vec![b'x'; n];
        assert_eq!(
            strings(&format!("\"{}\"", "x".repeat(256))),
            Some(vec![x(255), x(1)])
        );
        assert_eq!(strings(&"x".repeat(300)), Some(vec![x(255), x(45)]));
        assert_eq!(strings(&"x".repeat(255)), Some(vec![x(255)]));
        assert_eq!(strings(" two words "), Some(vec![b"two words".to_vec()]));
        assert_eq!(
            strings(r#""a" b "c""#),
            Some(vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec()])
        );
        assert_eq!(strings(r#""a\999b""#), Some(vec![vec![b'a', 231, b'b']]));
        assert_eq!(strings(r#""abc"#), Some(vec![b"\"abc".to_vec()]));
        // The empty quoted string of `"a" "" "b"` is a string (observed on 2026-12-09); in any
        // other form it was not observed served.
        assert_eq!(
            strings(r#""a" "" "b""#),
            Some(vec![b"a".to_vec(), Vec::new(), b"b".to_vec()])
        );
        assert_eq!(strings(r#""" "x""#), None);
        assert_eq!(strings(r#""x" """#), None);
        assert_eq!(strings(r#""a" "" "" "b""#), None);
        assert_eq!(strings(r#""a" "" "b" "" "c""#), None);
        assert_eq!(strings(r#""a" "b" "" "c""#), None);
        assert_eq!(strings(r#""a" "" b"#), None);
        assert_eq!(strings(r#""""#), None);
        assert_eq!(
            strings(r#""a""b""#),
            Some(vec![b"a".to_vec(), b"b".to_vec()])
        );
        assert_eq!(strings(&format!("\"a\" {}", "x".repeat(256))), None);
    }

    fn record(rtype: &str, content: &str, prio: serde_json::Value) -> Record {
        serde_json::from_value(serde_json::json!({
            "id": "1", "name": "www.example.org", "type": rtype, "content": content,
            "ttl": "600", "prio": prio, "notes": null
        }))
        .unwrap()
    }

    fn read(rtype: RecordType, content: &str, prio: serde_json::Value) -> RecordData {
        read_record(rtype, &record(&rtype.to_string(), content, prio))
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        let null = serde_json::Value::Null;
        for (rtype, content, prio, canonical) in [
            (RecordType::A, "192.0.2.1", null.clone(), "192.0.2.1"),
            (
                RecordType::AAAA,
                "2001:DB8:0::1",
                null.clone(),
                "2001:db8::1",
            ),
            (
                RecordType::CNAME,
                "Target.example.net",
                null.clone(),
                "target.example.net.",
            ),
            (
                RecordType::NS,
                "ns1.example.net.",
                null.clone(),
                "ns1.example.net.",
            ),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!("10"),
                "10 mail.example.org.",
            ),
            (
                RecordType::SRV,
                "5 5060 sip.example.org",
                serde_json::json!("1"),
                "1 5 5060 sip.example.org.",
            ),
            (
                RecordType::CAA,
                "0 issue \"letsencrypt.org\"",
                null.clone(),
                "0 issue \"letsencrypt.org\"",
            ),
            (RecordType::TXT, "v1", null.clone(), "\"v1\""),
            (
                RecordType::TXT,
                "\"quoted\" \"two\"",
                null.clone(),
                "\"quotedtwo\"",
            ),
        ] {
            let got = read(rtype, content, prio);
            assert!(got.is_canonical(), "{rtype} {content}");
            assert_eq!(got.as_str(), canonical, "{rtype} {content}");
        }
        let tlsa = read(RecordType::TLSA, "3 1 1 0a1b", null);
        assert!(tlsa.is_canonical());
        assert_eq!(tlsa, data(RecordType::TLSA, "3 1 1 0A1B"));
    }

    #[test]
    fn unparseable_fields_are_non_canonical() {
        for (rtype, content, prio) in [
            (RecordType::A, "not an address", serde_json::Value::Null),
            (RecordType::MX, "mail.example.org", serde_json::Value::Null),
            (
                RecordType::MX,
                "mail.example.org",
                serde_json::json!("70000"),
            ),
            (
                RecordType::SRV,
                "5060 sip.example.org",
                serde_json::json!("1"),
            ),
        ] {
            let got = read(rtype, content, prio);
            assert!(!got.is_canonical(), "{rtype} {content}");
        }
    }

    #[test]
    fn each_type_writes_the_documented_fields() {
        for (rtype, text, content, prio) in [
            (RecordType::A, "192.0.2.1", "192.0.2.1", None),
            (RecordType::AAAA, "2001:db8::1", "2001:db8::1", None),
            (
                RecordType::CNAME,
                "target.example.net.",
                "target.example.net",
                None,
            ),
            (RecordType::NS, "ns1.example.net.", "ns1.example.net", None),
            (
                RecordType::MX,
                "10 mail.example.org.",
                "mail.example.org",
                Some(10),
            ),
            (
                RecordType::SRV,
                "1 5 5060 sip.example.org.",
                "5 5060 sip.example.org",
                Some(1),
            ),
            (
                RecordType::CAA,
                "128 issuewild \"ca.example.net\"",
                "128 issuewild \"ca.example.net\"",
                None,
            ),
            (RecordType::TLSA, "3 1 1 0A1B", "3 1 1 0a1b", None),
            (RecordType::TXT, "\"v1\"", "\"v1\"", None),
            (
                RecordType::TXT,
                "\" lead; \\\"q\\\" \\\\ caf\\195\\169 \"",
                "\" lead; \\\"q\\\" \\\\ caf\\195\\169 \"",
                None,
            ),
        ] {
            let encoded = encode(rtype, &data(rtype, text)).unwrap();
            assert_eq!(
                encoded,
                Encoded {
                    content: content.to_owned(),
                    prio
                },
                "{rtype} {text}"
            );
            // Read back through the same fields, the value is the same.
            let prio = prio.map_or(serde_json::Value::Null, |p| {
                serde_json::json!(p.to_string())
            });
            assert_eq!(read(rtype, content, prio), data(rtype, text), "{rtype}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::MX, "10 192.0.2.1."),
            (RecordType::NS, "192.0.2.1."),
            // The root in other forms than the observed null MX and SRV "no service".
            (RecordType::MX, "10 ."),
            (RecordType::SRV, "1 0 5060 ."),
            (RecordType::SRV, "0 0 1 ."),
            (RecordType::SRV, "0 1 0 ."),
            (RecordType::SRV, "1 0 0 ."),
            (RecordType::TXT, "\"\""),
            (RecordType::CAA, "0 issue \"\""),
            (RecordType::CAA, "0 issue \"say \\\"hi\\\"\""),
            (RecordType::CAA, "0 issue \"tab\\009\""),
            (RecordType::HTTPS, "1 . alpn=H2"),
            (RecordType::SVCB, "1 . ipv6hint=2001:db8::1"),
            (RecordType::PTR, "host.example.net."),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }

    /// TXT `content` in both forms the API was observed to take (module documentation, "TXT
    /// content"), and what the client makes of each.
    #[test]
    fn txt_content_reads_by_the_observed_rules() {
        let x300 = "x".repeat(300);
        let long = format!("\"{}\" \"{}\"", "x".repeat(255), "x".repeat(45));
        for (content, canonical) in [
            // Unquoted: one string, the text as it is.
            ("plain", "\"plain\""),
            ("two words", "\"two words\""),
            ("semi;colon k=v", "\"semi;colon k=v\""),
            ("a\"b", "\"a\\\"b\""),
            ("café", "\"caf\\195\\169\""),
            (x300.as_str(), long.as_str()),
            // Unquoted: backslash escapes, trimmed ends.
            ("a\\b", "\"ab\""),
            ("a\\\\b", "\"a\\\\b\""),
            ("caf\\195\\169", "\"caf\\195\\169\""),
            (" lead and trail ", "\"lead and trail\""),
            // Quoted: zone-file rules.
            ("\"quoted words\"", "\"quoted words\""),
            ("\"part one\" \"part two\"", "\"part onepart two\""),
            ("\"a\\\"b\"", "\"a\\\"b\""),
            ("\"a\\\\b\"", "\"a\\\\b\""),
            ("\"caf\\195\\169\"", "\"caf\\195\\169\""),
            ("\"café\"", "\"caf\\195\\169\""),
            ("\"  lead and trail  \"", "\"  lead and trail  \""),
            ("\"two  spaces\"", "\"two  spaces\""),
        ] {
            let got = read(RecordType::TXT, content, serde_json::Value::Null);
            assert!(got.is_canonical(), "{content}");
            assert_eq!(got.as_str(), canonical, "{content}");
        }
        // The forms the probe of 2026-12-07 tried (module documentation, "TXT content").
        for (content, canonical) in [
            ("a\\qb", "\"aqb\""),
            ("a\\", "\"a\""),
            ("a\\1b", "\"a1b\""),
            ("a\\999b", "\"a\\231b\""),
            ("\"abc", "\"\\\"abc\""),
            ("abc\"", "\"abc\\\"\""),
            ("\"a\" b \"c\"", "\"abc\""),
            ("\"a\\qb\"", "\"aqb\""),
            ("\"a\\999b\"", "\"a\\231b\""),
            ("\"a\\001b\"", "\"a\\001b\""),
            ("a\tb", "\"a\\009b\""),
            ("\"\\200\"", "\"\\200\""),
        ] {
            let got = read(RecordType::TXT, content, serde_json::Value::Null);
            assert!(got.is_canonical(), "{content}");
            assert_eq!(got.as_str(), canonical, "{content}");
        }
    }

    /// Values the probe of 2026-12-07 showed the provider to store and serve as written, in the
    /// form the client sends.
    #[test]
    fn values_observed_on_2026_12_07_are_sent() {
        for (rtype, text, content, prio) in [
            (RecordType::MX, "0 .", ".", Some(0)),
            (RecordType::SRV, "0 0 0 .", "0 0 .", Some(0)),
            (RecordType::TXT, "\"a\\001b\"", "\"a\\001b\"", None),
            (RecordType::TXT, "\"\\200\"", "\"\\200\"", None),
            (
                RecordType::CAA,
                "0 issue \"ca.example.net; account=1\"",
                "0 issue \"ca.example.net; account=1\"",
                None,
            ),
            (
                RecordType::CAA,
                "0 issue \"ca example net\"",
                "0 issue \"ca example net\"",
                None,
            ),
            (
                RecordType::CAA,
                "0 issue \"ca\\\\example\"",
                "0 issue \"ca\\\\example\"",
                None,
            ),
            (
                RecordType::CAA,
                "0 issuemail \"ca.example.net\"",
                "0 issuemail \"ca.example.net\"",
                None,
            ),
            (
                RecordType::CAA,
                "0 contactemail \"security@example.net\"",
                "0 contactemail \"security@example.net\"",
                None,
            ),
            (
                RecordType::SSHFP,
                "1 1 0123456789ABCDEF0123456789ABCDEF01234567",
                "1 1 0123456789abcdef0123456789abcdef01234567",
                None,
            ),
            (RecordType::HTTPS, "1 . alpn=h2", "1 . alpn=h2", None),
            // 2026-12-08.
            (RecordType::TXT, "\"a\\000b\"", "\"a\\000b\"", None),
            (
                RecordType::CAA,
                "0 issuevmc \"ca.example.net\"",
                "0 issuevmc \"ca.example.net\"",
                None,
            ),
            (
                RecordType::CAA,
                "0 issue \"caf\\195\\169\"",
                "0 issue \"caf\\195\\169\"",
                None,
            ),
            (
                RecordType::HTTPS,
                "0 svc.example.net.",
                "0 svc.example.net.",
                None,
            ),
            (
                RecordType::HTTPS,
                "1 . ipv4hint=192.0.2.1",
                "1 . ipv4hint=192.0.2.1",
                None,
            ),
            (
                RecordType::SVCB,
                "1 svc.example.net. mandatory=port port=8443",
                "1 svc.example.net. mandatory=port port=8443",
                None,
            ),
            (
                RecordType::SVCB,
                "1 svc.example.net. port=8443",
                "1 svc.example.net. port=8443",
                None,
            ),
        ] {
            let encoded = encode(rtype, &data(rtype, text)).unwrap();
            assert_eq!(
                encoded,
                Encoded {
                    content: content.to_owned(),
                    prio
                },
                "{rtype} {text}"
            );
            // Read back through the same fields, the value is the same.
            let prio = prio.map_or(serde_json::Value::Null, |p| {
                serde_json::json!(p.to_string())
            });
            assert_eq!(read(rtype, content, prio), data(rtype, text), "{rtype}");
        }
    }

    /// A value is written as its canonical text and reads back equal, also in more than one
    /// character-string; what the client wrote before, unquoted, reads as the same value.
    #[test]
    fn txt_values_round_trip() {
        let long = format!("{}é{}", "x".repeat(254), "y".repeat(100));
        for value in [
            "v1",
            "two  words",
            " edge ",
            "a\"b\\c;d",
            "café",
            long.as_str(),
        ] {
            let data = super::Txt::new(value).unwrap().to_data().unwrap();
            let encoded = encode(RecordType::TXT, &data).unwrap();
            assert_eq!(encoded.content, data.as_str(), "{value}");
            assert_eq!(
                read(RecordType::TXT, &encoded.content, serde_json::Value::Null),
                data,
                "{value}"
            );
        }
        assert_eq!(
            read(RecordType::TXT, "v1", serde_json::Value::Null),
            data(RecordType::TXT, "\"v1\"")
        );
    }
}
