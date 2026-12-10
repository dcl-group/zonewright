//! Record-level operations: the `WholeSet` shape of the record layer (`crate::rrsets`) over the
//! record set primitives of `rrset.rs`, the listing of a zone, and the mapping between the API's
//! `data` elements and `RecordData`.
//!
//! The native unit is the record set, addressed by name and type, and every change goes through
//! the strict `updateRecordSets`: a write over an existing set carries that set, exactly as read,
//! in `deletions` and the new set in `additions`; a write of a new set carries only the
//! addition, which the API refuses when a set of that name and type exists; a delete carries only
//! the deletion. "Returns error when: Deleted record is not found; Found record with matched
//! type and name but different TTL, value, or description; Attempted to add record with existing
//! name and type"
//! (<https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets>). So the provider
//! checks, in the request that writes, that the set is still the one the client read, whatever
//! the caller's `Expect`: `Preconditions::Atomic`. The record layer evaluates `Expect` against
//! the read and, after `Error::Conflict` (a refusal that a new read explains by a changed set,
//! `rrset.rs`), runs the operation once more from the read.
//!
//! - `Expect::Absent`: the layer refuses an existing set after the read; a set created between
//!   the read and the write makes the addition-only write fail, and the re-run then finds the set
//!   and ends in `PreconditionFailed`.
//! - `Expect::Any`: read, then the strict write conditional on what was read, repeated once on a
//!   conflict. `upsertRecordSets` is not used: it is documented as "Method without strict
//!   control" whose `replacements` "Entirely replace specified record sets"
//!   (<https://yandex.cloud/en/docs/dns/api-ref/DnsZone/upsertRecordSets>); design section 3.4
//!   requires the conditional write for every write at an atomic provider, and the TXT value
//!   operations, which share the record sets, rely on it.
//!
//! # Data per type
//!
//! The API reference describes `data` only as "Data of the record set", 1 to 100 elements of 1 to
//! 1024 characters (`RecordSet`, [listRecordSets]). The text form of each type is given by the
//! Cloud DNS page on resource records ([record types], read 2026-11-15), which gives a
//! description and examples for each type:
//!
//! | Type        | Form and examples on the record types page                                       |
//! | ----------- | -------------------------------------------------------------------------------- |
//! | A           | an IPv4 address: `192.0.2.1`                                                     |
//! | AAAA        | an IPv6 address: `2001:db8::1`                                                   |
//! | CNAME       | "Alias for an FQDN": `host.example.com.`                                         |
//! | ANAME       | like CNAME, may coexist with other types: `example.com.website.yandexcloud.net`  |
//! | MX          | preference and the exchange's FQDN: `10 mx-primary.example.com.`                 |
//! | NS          | a name server: `ns1.example.com.`                                                |
//! | PTR         | a name: `host1.example.com.`                                                     |
//! | SRV         | priority, weight, port, target (an FQDN): `10 70 8080 host.example.com.`         |
//! | CAA         | flag, tag, value in double quotes: `0 issue "ca.example.net"`                    |
//! | SVCB, HTTPS | priority, target, parameters: `1 . alpn=h3,h3-29,h2 ipv4hint=10.0.0.1`           |
//! | TXT         | text; spaces separate strings, so a value with spaces is quoted: `"v=spf1 … -all"` |
//! | SOA         | created automatically: `ns1.yandexcloud.net. mx.cloud.yandex.net. 1 10800 …`      |
//!
//! These are the presentation formats of the types (RFC 1035 section 5), which is what the
//! canonical text of design section 4.3 is.
//!
//! TLSA is not on the page, and earlier versions of this client and of `PROVIDERS.md` concluded
//! from that, and from the record-level implementation before them, that "the API does not
//! accept TLSA". Observed against the live API of Yandex Cloud on 2026-12-06 (a plain
//! `updateRecordSets` request, then the listing): a TLSA record set with the data `3 1 1` and 64
//! hexadecimal digits was accepted (`200`, the operation done) and listed as sent. The
//! documentation and the observed behavior disagree; the code follows the observation: TLSA is
//! in `record_types`, read with the strict parser and written as its canonical text (usage,
//! selector, matching type, the association data in lowercase hexadecimal: RFC 6698 section
//! 2.2). A second probe and the client's live test of the same day: the zone's name servers
//! serve a TLSA set as written.
//!
//! Names inside values. The page's examples for CNAME, MX, NS, PTR, SRV, SVCB, HTTPS and SOA
//! spell names absolute with the trailing dot; the fields are described as an "FQDN". The page
//! never says what a name without the trailing dot inside a value means, and never mentions `@`.
//! Its ANAME section shows dotless names that are plainly absolute (`example.com.website.
//! yandexcloud.net`, and `10 mx.example.com` for the zone `example.com.`); the sentence "The
//! service uses MASTER FILES format", in which a dotless name would be relative to the zone,
//! stands in the TXT section and speaks of `;`, quotes and spaces in TXT.
//!
//! Observed against the live API of Yandex Cloud on 2026-12-06 (plain `updateRecordSets`
//! requests, the listing, and the answers of the zone's two name servers): the CNAME data
//! `target.example.net` and `www` and the MX data `10 mx.example.net`, without the trailing dot,
//! are accepted and listed as sent, and the name servers serve them as the absolute names
//! `target.example.net.`, `www.` and `mx.example.net.`, not as names relative to the zone. So,
//! unlike a master file, a name inside a value is absolute with or without the dot.
//!
//! A second probe of the same day showed the same for the SRV data `10 20 5060
//! sip.example.net` and the HTTPS data `1 svc.example.net alpn=h2`: accepted, listed as sent,
//! served with the targets `sip.example.net.` and `svc.example.net.`. The NS data
//! `ns.example.net` was accepted and listed as sent too, but what is served for it was not
//! seen: the set is a delegation, which a server states in the authority section, and the
//! probe read the answer section. `@` as a CNAME value is refused (`400`, code 3,
//! "RecordSet.data\[0\] is invalid").
//!
//! [`read_content`] therefore reads a CNAME, ANAME, MX, NS, PTR, SRV, HTTPS or SVCB value whose
//! name lacks the trailing dot as the canonical absolute name, the value DNS serves and the
//! inspector sees (NS, PTR, ANAME and SVCB observed on 2026-12-07, [`read_content`]), and `@` as
//! an SRV, HTTPS or SVCB target as the root (observed for SRV and SVCB on 2026-12-07; HTTPS by its
//! shared form, an inference); `@` is refused in the other types that hold a name. SVCB sets
//! were also written by `live_yandex_cloud_assumptions` on 2026-12-07 and served by both name
//! servers as written. The provider's text is not rewritten for that: a `set_rrset` that asks for
//! the canonical value finds it held and answers `Unchanged`, and a write that changes another
//! member of the set sends this one back verbatim, as read. A value the readings leave undecided
//! stays non-canonical data (design section 4.9): never read as relative, never read as
//! absolute, never equal to a canonical value, so a `set_rrset` that asks for a canonical value
//! replaces it rather than answering `Unchanged`, and a listing shows the provider's text.
//!
//! TXT is read by `txt::read_txt`, the rule the TXT value operations read by too (and in the
//! kept reading by `txt::read_txt_strings`, below): the TXT
//! section's master-file statement ("The space character serves as a separator. If an input
//! string has spaces, it will be perceived as multiple strings."), unquoted text with spaces
//! being several strings, which is what the name servers were seen to serve (`txt.rs` has the
//! table). Data that rule leaves undecided are non-canonical.
//!
//! A value is written as its canonical text, names absolute with the trailing dot as in the
//! page's examples, with these limits, each checked by [`write_content`]:
//!
//! - Escapes. A TXT value is sent as quoted 255-octet chunks ("Chunks longer than 255
//!   characters are split automatically", same page; design section 11.2) with the escapes of
//!   the canonical text: `\"`, `\\`, and `\DDD` for every octet outside printable ASCII.
//!   Observed on 2026-12-06 (`txt.rs`): the API takes each of the three inside a quoted string
//!   and the name servers serve the octets they denote, while text outside ASCII as such is
//!   refused (`400`, code 3; the page: "Only ASCII characters are supported"). A CAA value with
//!   an escaped quote (`0 issue "ca.example.net; account=\"x\""`) was accepted and served as
//!   written (second probe of the same day), so a CAA value whose canonical text needs `\"` is
//!   sent. No other escape was observed outside TXT and no source describes one, so a CAA
//!   value with `\` or a byte outside printable ASCII, and a name with a label that needs an
//!   escape, are not sent.
//! - Length. A data element is at most 1024 characters ([listRecordSets]; the page: "TXT records
//!   have a maximum length of 1024 characters"), counted on the text sent.
//! - CAA. Any tag of letters and digits (RFC 8659 section 4.1). Observed against the live API
//!   of Yandex Cloud on 2026-12-07 (standard probe `values`): the tag `tbs`, which the page does
//!   not list (it lists `issue`, `issuewild`, `iodef`, `contactemail`, `contactphone`), is
//!   accepted, listed and served as sent, so the client no longer keeps to the page's list. A
//!   value with an escaped backslash (`0 issue "ca\\example.net"`) is accepted and listed as sent
//!   but served as `"caexample.net"`, the backslash dropped, and a value outside ASCII is
//!   refused (`400`, code 3), so neither is sent. A CAA value with a backslash other than that
//!   of `\"` that another writer stored is read as non-canonical: what is listed is not what is
//!   served.
//! - SVCB and HTTPS. The parameters the page names with the spelling of RFC 9460:
//!   `mandatory`, `alpn`, `no-default-alpn`, `port`, `ipv4hint`, `ipv6hint`, and `ech` and the
//!   numbered keys `keyN`. The page writes `alpn` unquoted (`alpn=h3,h3-29,h2`), and so does the
//!   client, for identifiers of letters, digits, `-`, `.`, `_` and `/` only, and a `keyN` value
//!   of those characters; other values would need the quoted or escaped form, which was not
//!   observed. Observed against the live API of Yandex Cloud on 2026-12-07 (standard probe
//!   `values`: plain requests, the listing and both name servers): `1 . ech=AAAA` and `1 .
//!   key65000=abc`, in SVCB and in HTTPS, are accepted, listed as sent and served as
//!   `ech=AAAA` and `key65000="abc"`; `echconfig=AAAA`, the older name the page uses, is
//!   accepted and served as `ech=AAAA`, so [`read_content`] reads it as `ech`.
//! - ANAME. The page's example (`example.com.website.yandexcloud.net`) has no trailing dot; the
//!   client writes the canonical name with the dot, the absolute form the page uses for CNAME,
//!   to which ANAME "is similar", and reads a dotless name as non-canonical data, as above.
//! - SOA is not written by `set_rrset` (design section 3.4); `update_soa` changes its fields
//!   through the same strict call (`soa.rs`). A type the API lists that is outside
//!   `record_types` is still listed, canonical where its text parses.
//!
//! # The NS rrset at the zone apex
//!
//! Written by `set_rrset` under `Expect::Matches` only, as one strict `updateRecordSets` that
//! deletes the set as read and adds the new one (`ApexNs::Writable`; the record layer refuses
//! `Any`, `Absent` and every delete of it before any request, so the apex never loses its set).
//! Observed against the live API of Yandex Cloud on 2026-12-09 (a probe of plain requests in a
//! throwaway zone that was never delegated, whose assigned name servers answered it): a new
//! zone holds an NS set of the provider's two name servers; the set widened by a third target,
//! the extra target alone without the provider's servers, and the set as read were each taken
//! (`200`, the operation done), read back and served by both assigned servers at once. The API
//! does not require its own servers in the set, and neither does the client: a set without them
//! makes the zone unreachable once a parent delegates to those servers, which the crate cannot
//! see.
//!
//! A canonical value read from the API that the caller asks for again is `Unchanged`, and the
//! provider's text is left as it is; a write keeps every element it does not change verbatim as
//! it was read, and the strict condition protects the set.
//!
//! Two equal elements in one `data` are refused by the API (`400`, code 3, "Elements must be
//! unique", observed on 2026-12-06). The record layer never sends a value the set already
//! holds, so the client sends none.
//!
//! # TXT records in the kept reading
//!
//! The client offers TXT records as their character-strings (`TxtBoundaries::Kept`, design
//! section 2.6), on what the live API was seen to do with them (`txt.rs` has the table, observed
//! on 2026-12-06, 2026-12-07 and 2026-12-09): a `data` element of several quoted strings is
//! listed as sent and served as those strings, and a quoted string of more than 255 octets is
//! stored already cut (`"<255>" "<rest>"`) and served so.
//!
//! - Reading ([`read_content_with`]): `txt::read_txt_strings`, the strings of the rule the
//!   joined reading joins; data that rule leaves undecided, a listed string of more than 255
//!   octets (not seen), and strings of a form the client does not write ([`kept_form_seen`]: an
//!   empty string beside others in any form but `"a" "" "b"`), whose serving was not seen, are
//!   non-canonical data, as listed.
//! - Writing: the canonical text of the kept reading, quoted strings of at most 255 octets
//!   separated by one space with the escapes the API takes (`txt.rs`), is sent as the element,
//!   each string as written. Observed against the live API of Yandex Cloud on 2026-12-09 (a
//!   probe of plain `updateRecordSets` requests, `getRecordSet`, the listing and both name
//!   servers): `"a" "" "b"` was listed as sent and served as the strings `a`, ``, `b`; one quoted
//!   string of exactly 255 octets was listed as sent and served as one string; and the two
//!   elements `"ab"` and `"a" "b"` in one set, one joined value in two cuts, were taken (no
//!   duplicate refusal), listed in that order and served as two records. So the form of three
//!   strings with an empty one between two that are not empty is sent, and so is a new element
//!   whose joined value another element of the set holds in other cuts. Every other form with an
//!   empty string beside others (first or last, two in a row, or two or more strings around one,
//!   such as `"a" "" "b" "" "c"` or `"a" "b" "" "c"`) was not seen and is not sent
//!   ([`kept_form_seen`]; decision 149 (7)). An element over 1024 characters is not sent
//!   ([`write_content`]).
//!
//! # Attributes the model does not carry
//!
//! A record set has a `description`. A write over an existing set repeats it, with the set's
//! name and type, in the addition (and the whole object as read in the deletion); a new set gets
//! none. The record set has one TTL; there are no per-record attributes and no disabled records.
//!
//! [listRecordSets]: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/listRecordSets
//! [record types]: https://yandex.cloud/en/docs/dns/concepts/resource-record

use serde_json::{Map, Value};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::provider::ZoneListing;
use crate::record::{
    Caa, CharacterStrings, RecordData, RecordType, RrsetTtl, SvcParam, Svcb, TxtBoundaries,
    TxtDialect,
};
use crate::redact::Detail;
use crate::rrsets::{self, Current, Found, Listing, Member, RrsetBase, SetTtl, Stored, WholeSet};

use super::client::YandexCloud;
use super::rrset::{RecordSet, absolute, data_of, ttl_of};
use super::txt::{MAX_DATA, read_txt, read_txt_strings};

/// Longest data element.
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/listRecordSets (`data[]`: "The
// maximum string length in characters for each value is 1024").
pub(super) const MAX_ELEMENT: usize = 1024;

/// A value as the API returned it (see the module documentation): TXT by `txt::read_txt`; any
/// other type by the strict parser, names read as absolute. A CNAME, ANAME, MX, NS, PTR, SRV,
/// HTTPS or SVCB value whose name lacks the trailing dot is the canonical absolute name; `@` as
/// an SRV, HTTPS or SVCB target is the root, `.`; an SVCB or HTTPS `echconfig` is `ech`. A
/// value of another type with a name that reads differently relative to `zone` than absolute
/// is non-canonical data.
///
/// Observed against the live API of Yandex Cloud on 2026-12-06 (plain `updateRecordSets`
/// requests, the listing, the answers of the zone's two name servers): the CNAME data
/// `target.example.net` and `www`, the MX data `10 mx.example.net`, the SRV data `10 20 5060
/// sip.example.net` and the HTTPS data `1 svc.example.net alpn=h2` are listed as sent and
/// served with the names `target.example.net.`, `www.`, `mx.example.net.`, `sip.example.net.`
/// and `svc.example.net.`.
///
/// Observed against the live API of Yandex Cloud on 2026-12-07 (standard probe `foreign`:
/// plain requests, the listing, both name servers; then `live_yandex_cloud_foreign_forms`,
/// which read the same sets through the client before this change): the NS data
/// `ns.example.net`, the PTR data `ptr.example.net` and the SVCB data `1 svc.example.net
/// alpn=h2` are listed as sent and served as `ns.example.net.`, `ptr.example.net.` and `1
/// svc.example.net. alpn="h2"`; an ANAME whose data name an A set of the zone without the dot
/// (`host.label.example.org`) is served with that set's address, and one whose data are the
/// same name relative to the zone (`host.label`) is served with none, so a dotless ANAME
/// target is absolute too. `@` is refused as CNAME, ANAME, NS and PTR data (`400`, code 3,
/// "RecordSet.data[0] is invalid") and as an MX exchange (`10 @`: `400`, "Null MX must have
/// priority 0 and be the only MX record"), and accepted as an SRV and SVCB target, listed as
/// sent and served as the root: `10 20 5060 .`, `1 . alpn="h2"`. The standard probe `values`
/// of the same day: `echconfig=AAAA` is listed as sent and served as `ech=AAAA`.
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record (read 2026-11-15): names in
// the examples absolute with the trailing dot, fields described as "FQDN"; nothing on dotless
// names or `@` inside values; the dotless ANAME section examples are absolute.
pub(super) fn read_content(zone: &DomainName, rtype: RecordType, content: &str) -> RecordData {
    // A CAA value with a backslash other than that of `\"`: listed as sent but served with the
    // backslash dropped (module documentation, observed on 2026-12-07), so the listed text is
    // not what the name servers serve. Read as non-canonical, as `write_content` refuses it.
    if rtype == RecordType::CAA && content.replace("\\\"", "").contains('\\') {
        return RecordData::non_canonical(content);
    }
    if rtype == RecordType::TXT {
        return read_txt(content)
            .and_then(|value| value.to_data().ok())
            .unwrap_or_else(|| RecordData::non_canonical(content));
    }
    // The served form of `@` as a target and of `echconfig`.
    let target_at = match rtype {
        RecordType::SRV => Some(3),
        RecordType::SVCB | RecordType::HTTPS => Some(1),
        _ => None,
    };
    let served: String = content
        .split(' ')
        .enumerate()
        .map(|(index, field)| {
            if Some(index) == target_at && field == "@" {
                ".".to_owned()
            } else if target_at == Some(1) && index > 1 {
                match field.strip_prefix("echconfig=") {
                    Some(value) => format!("ech={value}"),
                    None => field.to_owned(),
                }
            } else {
                field.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    let absolute = RecordData::from_provider(rtype, &served, None, TxtDialect::Presentation);
    // A dotless name is the only text the two readings take differently.
    if absolute.is_canonical()
        && RecordData::parse_provider(rtype, &served, Some(zone))
            .ok()
            .as_ref()
            != Some(&absolute)
    {
        let observed = matches!(
            rtype,
            RecordType::CNAME
                | RecordType::ANAME
                | RecordType::MX
                | RecordType::NS
                | RecordType::PTR
                | RecordType::SRV
                | RecordType::HTTPS
                | RecordType::SVCB
        ) && !served.split_ascii_whitespace().any(|field| field == "@");
        if !observed {
            return RecordData::non_canonical(content);
        }
    }
    absolute
}

/// A value as the API returned it, in the TXT reading `txt`: [`read_content`] in the joined
/// reading and for every type but TXT; TXT data in the kept reading by
/// `txt::read_txt_strings` (module documentation, "TXT records in the kept reading").
pub(super) fn read_content_with(
    zone: &DomainName,
    rtype: RecordType,
    content: &str,
    txt: TxtBoundaries,
) -> RecordData {
    if rtype == RecordType::TXT && txt == TxtBoundaries::Kept {
        // The master-file reading of the element gives its strings; written as quoted
        // presentation text, every string quoted, they are read by the crate's kept reader.
        // Data that reading leaves undecided are kept as the provider's text, and so are
        // strings of a form the client does not write, whose serving was not seen
        // ([`kept_form_seen`]; decision 149 (7)).
        return match read_txt_strings(content).and_then(|strings| strings.to_data().ok()) {
            Some(quoted) => {
                let read = RecordData::from_provider_kept(
                    RecordType::TXT,
                    quoted.as_str(),
                    None,
                    TxtDialect::Presentation,
                );
                if read.is_canonical() && !kept_form_seen(RecordType::TXT, &read) {
                    RecordData::non_canonical(content)
                } else {
                    read
                }
            }
            None => RecordData::non_canonical(content),
        };
    }
    read_content(zone, rtype, content)
}

/// A TXT value of the kept reading is sent, and read as canonical, only in a form seen at the API
/// (module documentation, "TXT records in the kept reading"; decision 149 (7)): strings that are
/// not empty, or the one form seen with an empty string beside others, three strings with the
/// empty one in the middle (`"a" "" "b"`). One empty string alone is the joined reading's form of
/// the empty value and passes, and so does every other type and the joined reading (whose
/// canonical form never has an empty string beside others).
fn kept_form_seen(rtype: RecordType, data: &RecordData) -> bool {
    if rtype != RecordType::TXT {
        return true;
    }
    CharacterStrings::from_data(data).is_ok_and(|kept| match kept.strings() {
        [_] => true,
        [a, empty, b] if empty.is_empty() => !a.is_empty() && !b.is_empty(),
        strings => strings.iter().all(|string| !string.is_empty()),
    })
}

/// The API's text for a value, or `None` when the client cannot send it (see the module
/// documentation).
pub(super) fn write_content(rtype: RecordType, data: &RecordData) -> Option<String> {
    // The escapes of the canonical text are established for TXT, and `\"` alone for CAA.
    let text = data.as_str();
    let escapes_known = match rtype {
        RecordType::TXT => true,
        RecordType::CAA => !text.replace("\\\"", "").contains('\\'),
        _ => !text.contains('\\'),
    };
    if !data.is_canonical() || !escapes_known {
        return None;
    }
    let text = match rtype {
        RecordType::A
        | RecordType::AAAA
        | RecordType::CNAME
        | RecordType::ANAME
        | RecordType::MX
        | RecordType::NS
        | RecordType::PTR
        | RecordType::SRV
        | RecordType::TLSA
        | RecordType::TXT => Some(data.as_str().to_owned()),
        RecordType::CAA => caa_content(data),
        RecordType::SVCB | RecordType::HTTPS => svcb_content(data),
        _ => None,
    }?;
    (text.chars().count() <= MAX_ELEMENT).then_some(text)
}

/// CAA: the canonical text, for any tag (module documentation: a tag the page does not list was
/// observed to be stored and served as sent).
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record, CAA ("128 issue
// \"ca.example.net\""); RFC 8659 section 4.1 (the tag).
fn caa_content(data: &RecordData) -> Option<String> {
    Caa::from_data(data).ok()?;
    Some(data.as_str().to_owned())
}

/// SVCB and HTTPS: the canonical text with `alpn` unquoted, for the parameters the record types
/// page names.
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record, SVCB and HTTPS ("1
// svc1.example.net. ipv6hint=2001:db8::1 port=1234", "1 . alpn=h3,h3-29,h2 ipv4hint=10.0.0.1
// ipv6hint=::1"; parameters port, alpn, no-default-alpn, ipv4hint, ipv6hint, mandatory).
fn svcb_content(data: &RecordData) -> Option<String> {
    /// Keys of the named parameters, for `mandatory` (RFC 9460 section 14.3.2).
    const NAMED: &[u16] = &[1, 2, 3, 4, 5, 6];
    let plain = |octets: &[u8]| {
        !octets.is_empty()
            && octets
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'/'))
    };
    let svcb = Svcb::from_data(data).ok()?;
    let mut unquote = vec!["alpn".to_owned()];
    for param in &svcb.params {
        let sendable = match param {
            SvcParam::Mandatory(keys) => keys.iter().all(|key| NAMED.contains(key)),
            SvcParam::Alpn(ids) => ids.iter().all(|id| plain(id)),
            SvcParam::NoDefaultAlpn
            | SvcParam::Port(_)
            | SvcParam::Ipv4Hint(_)
            | SvcParam::Ech(_)
            | SvcParam::Ipv6Hint(_) => true,
            SvcParam::Other { key, value } => {
                unquote.push(format!("key{key}"));
                plain(value)
            }
        };
        if !sendable {
            return None;
        }
    }
    // Canonical text writes `alpn="id1,id2"` and `keyN="value"`; the values hold no quote
    // (checked above). They are sent unquoted, the form observed.
    let mut text = data.as_str().to_owned();
    for key in unquote {
        let opening = format!("{key}=\"");
        let Some(start) = text.find(&opening) else {
            // A numbered key the canonical text spells by a name is not sent.
            if key == "alpn" {
                continue;
            }
            return None;
        };
        let (head, rest) = text.split_at(start);
        let quoted = rest.get(opening.len()..)?;
        let end = quoted.find('"')?;
        let value = quoted.get(..end)?;
        let tail = quoted.get(end + 1..)?;
        text = format!("{head}{key}={value}{tail}");
    }
    Some(text)
}

impl RrsetBase for YandexCloud {
    fn provider(&self) -> ProviderId {
        ProviderId::YandexCloud
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn max_records(&self) -> Option<usize> {
        Some(MAX_DATA)
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        kept_form_seen(rtype, data) && write_content(rtype, data).is_some()
    }
}

/// The record layer's view of a record set the API returned, read in the TXT reading `txt`.
fn found(
    zone: &DomainName,
    rtype: RecordType,
    set: Value,
    txt: TxtBoundaries,
) -> Result<Found<String, RecordSet>, Error> {
    let records = data_of(&set)?
        .into_iter()
        .map(|text| Stored {
            data: read_content_with(zone, rtype, text, txt),
            enabled: true,
            ttl: None,
            handle: text.to_owned(),
        })
        .collect();
    Ok(Found {
        records,
        ttl: ttl_of(&set).and_then(|secs| RrsetTtl::from_secs(secs).ok()),
        snapshot: RecordSet(set),
    })
}

impl WholeSet for YandexCloud {
    /// The data element as the API returned it.
    type Handle = String;
    type Snapshot = RecordSet;
    /// The zone identifier the read used.
    type Context = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Current<String, RecordSet, String>, Error> {
        self.read_with(zone, name, rtype, TxtBoundaries::Joined)
            .await
    }

    async fn read_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Current<String, RecordSet, String>, Error> {
        let (zone_id, set) = self.read_set(zone, name, &rtype.to_string()).await?;
        Ok(Current {
            context: zone_id,
            found: set.map(|set| found(zone, rtype, set, txt)).transpose()?,
        })
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        zone_id: &String,
        prior: Option<&RecordSet>,
        members: &[Member<'_, String>],
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let type_name = rtype.to_string();
        let data =
            members
                .iter()
                .map(|member| match member {
                    Member::Kept(record) | Member::Enabled(record) => {
                        Ok(Value::String(record.handle.clone()))
                    }
                    Member::Added(data) => write_content(rtype, data).map(Value::String).ok_or(
                        Error::InvalidInput {
                            detail: Detail::constant(
                                "the provider's encoding of this record data is not established",
                            ),
                            code: None,
                            maybe_applied: false,
                        },
                    ),
                })
                .collect::<Result<Vec<Value>, Error>>()?;
        let (deletions, addition) = match prior {
            None => {
                let ttl = match ttl {
                    SetTtl::Requested(RrsetTtl::Explicit(ttl))
                    | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
                    SetTtl::Existing(None | Some(RrsetTtl::ProviderDefault))
                    | SetTtl::Default
                    | SetTtl::Requested(RrsetTtl::ProviderDefault) => self.ttl,
                };
                let mut set = Map::new();
                set.insert(
                    "name".into(),
                    Value::String(absolute(zone, name)?.to_owned()),
                );
                set.insert("type".into(), Value::String(type_name.clone()));
                set.insert("ttl".into(), Value::String(ttl.to_string()));
                set.insert("data".into(), Value::Array(data));
                (Vec::new(), Value::Object(set))
            }
            Some(prior) => (vec![prior.0.clone()], replaced(prior, data, ttl)),
        };
        let written = self
            .api
            .update_record_sets(zone_id, &deletions, &[addition])
            .await?;
        self.settle(zone, name, &type_name, zone_id, prior, written, false)
            .await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        zone_id: &String,
        prior: &RecordSet,
    ) -> Result<(), Error> {
        let written = self
            .api
            .update_record_sets(zone_id, std::slice::from_ref(&prior.0), &[])
            .await?;
        self.settle(
            zone,
            name,
            &rtype.to_string(),
            zone_id,
            Some(prior),
            written,
            true,
        )
        .await
    }
}

/// The record set that replaces `prior`: its name, type, TTL and description as read, with
/// `data`; the TTL replaced only when the caller asked for one (design section 3.6). The TTL is
/// sent as a string (an int64 in proto3 JSON).
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets (`RecordSet`:
// `name`, `type`, `ttl`, `data[]`, `description`).
pub(super) fn replaced(prior: &RecordSet, data: Vec<Value>, ttl: SetTtl) -> Value {
    let mut set = Map::new();
    for key in ["name", "type", "ttl", "description"] {
        if let Some(value) = prior.0.get(key) {
            set.insert(key.to_owned(), value.clone());
        }
    }
    if let SetTtl::Requested(RrsetTtl::Explicit(ttl)) = ttl {
        set.insert("ttl".into(), Value::String(ttl.as_secs().to_string()));
    }
    set.insert("data".into(), Value::Array(data));
    Value::Object(set)
}

/// The owner name of a listed record set. A name with the trailing dot is absolute, the only
/// form the API was seen to return (observed on 2026-12-06, `rrset.rs`: the listing and
/// `getRecordSet` state every name absolute with the trailing dot, whatever form it was sent
/// in). The other forms are read defensively and were never observed in an answer: `@` is the
/// apex, and any other text is relative to the zone, as the API takes names without the dot in
/// a request. Text without the trailing dot that ends with the zone's own name is not
/// interpreted: `None`, which the listing reports as skipped.
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/listRecordSets (`name`: "Domain
// name"; the filter example `name="works.on.my.machine."` spells a name absolute with the
// dot); lego yandexcloud.go:136 (names relative to the zone).
pub(super) fn owner_name(zone: &DomainName, text: &str) -> Option<DomainName> {
    if text.ends_with('.') {
        return DomainName::parse(text).ok();
    }
    if text == "@" {
        return Some(zone.clone());
    }
    let lower = text.to_ascii_lowercase();
    let suffix = zone.without_dot().to_ascii_lowercase();
    if lower == suffix || lower.ends_with(&format!(".{suffix}")) {
        return None;
    }
    DomainName::from_relative(text, zone).ok()
}

impl YandexCloud {
    /// `list_rrsets_with`: every record set of the zone in the TXT reading `txt`, all pages,
    /// under the zone-ID cache.
    pub(super) async fn list_zone(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        rrsets::check_list_with(self, zone, txt)?;
        let (_, sets) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| async move {
                    Ok(match self.api.record_sets(&id.id).await? {
                        Some(sets) => crate::http::Attempt::Done(sets),
                        None => crate::http::Attempt::Stale,
                    })
                },
            )
            .await?;
        let shape = || Error::Protocol {
            detail: Detail::constant(
                "the provider's record set listing is not in the expected form",
            ),
            maybe_applied: false,
        };
        let mut listing = Listing::new_with(zone, txt);
        for set in &sets {
            let name = set.get("name").and_then(Value::as_str).ok_or_else(shape)?;
            let type_name = set.get("type").and_then(Value::as_str).ok_or_else(shape)?;
            let ttl = ttl_of(set).and_then(|secs| RrsetTtl::from_secs(secs).ok());
            let data = data_of(set)?;
            // A type name that maps to no record type is skipped by the listing, whatever the
            // data hold; the data are then never parsed.
            let records = match type_name.parse::<RecordType>() {
                Ok(rtype) => data
                    .iter()
                    .map(|text| read_content_with(zone, rtype, text, txt))
                    .collect(),
                Err(_) => data
                    .iter()
                    .map(|text| RecordData::non_canonical(text))
                    .collect(),
            };
            listing.push(owner_name(zone, name), type_name, ttl, records);
        }
        listing.finish(ProviderId::YandexCloud)
    }
}

#[cfg(test)]
mod tests {
    use super::{kept_form_seen, owner_name, write_content};
    use crate::name::DomainName;
    use crate::record::{CharacterStrings, RecordData, RecordType};

    fn kept(strings: &[&[u8]]) -> RecordData {
        CharacterStrings::new(strings.iter().copied())
            .unwrap()
            .to_data()
            .unwrap()
    }

    /// The kept forms seen on 2026-12-09 are sent; every other form with an empty string beside
    /// others is not.
    #[test]
    fn kept_forms_not_seen_are_not_sent() {
        let txt = RecordType::TXT;
        assert!(kept_form_seen(txt, &kept(&[b""])));
        assert!(kept_form_seen(txt, &kept(&[b"a", b"b"])));
        assert!(kept_form_seen(txt, &kept(&[b"a", b"", b"b"])));
        assert!(!kept_form_seen(txt, &kept(&[b"a", b"", b"b", b"", b"c"])));
        assert!(!kept_form_seen(txt, &kept(&[b"a", b"b", b"", b"c"])));
        assert!(kept_form_seen(txt, &kept(&[&[b'x'; 255]])));
        assert!(kept_form_seen(txt, &kept(&[&[b'x'; 255], b"y"])));
        assert!(!kept_form_seen(txt, &kept(&[b"", b"x"])));
        assert!(!kept_form_seen(txt, &kept(&[b"x", b""])));
        assert!(!kept_form_seen(txt, &kept(&[b"a", b"", b"", b"b"])));
        assert!(!kept_form_seen(txt, &kept(&[b"", b""])));
    }

    fn dn(name: &str) -> DomainName {
        DomainName::parse(name).unwrap()
    }

    #[test]
    fn owner_names_are_read_absolute_relative_or_not_at_all() {
        let zone = dn("example.org");
        for (text, expected) in [
            ("www.example.org.", Some("www.example.org.")),
            ("example.org.", Some("example.org.")),
            ("@", Some("example.org.")),
            ("www", Some("www.example.org.")),
            ("*.www", Some("*.www.example.org.")),
            ("www.example.org", None),
            ("Example.ORG", None),
            ("example.net.", Some("example.net.")),
            ("bad..name", None),
        ] {
            assert_eq!(owner_name(&zone, text), expected.map(dn), "{text}");
        }
    }

    #[test]
    fn content_is_written_in_the_documented_form() {
        let send = |rtype: RecordType, text: &str| {
            write_content(rtype, &RecordData::parse(rtype, text).unwrap())
        };
        assert_eq!(
            send(RecordType::HTTPS, "1 . alpn=h3,h3-29,h2 ipv4hint=10.0.0.1").as_deref(),
            Some("1 . alpn=h3,h3-29,h2 ipv4hint=10.0.0.1")
        );
        assert_eq!(
            send(
                RecordType::SVCB,
                "1 svc1.example.net. ipv6hint=2001:db8::1 port=1234"
            )
            .as_deref(),
            Some("1 svc1.example.net. port=1234 ipv6hint=2001:db8::1")
        );
        assert_eq!(
            send(
                RecordType::SVCB,
                "1 . mandatory=alpn alpn=h2 no-default-alpn"
            )
            .as_deref(),
            Some("1 . mandatory=alpn alpn=h2 no-default-alpn")
        );
        // Observed on 2026-12-07: `ech` and a numbered key, unquoted, are stored and served.
        assert_eq!(
            send(RecordType::HTTPS, "1 . ech=AAAA").as_deref(),
            Some("1 . ech=AAAA")
        );
        assert_eq!(
            send(RecordType::HTTPS, "1 . key999=x").as_deref(),
            Some("1 . key999=x")
        );
        assert_eq!(send(RecordType::HTTPS, "1 . key999=\"a b\""), None);
        assert_eq!(send(RecordType::HTTPS, "1 . alpn=\"a b\""), None);
        assert_eq!(
            send(RecordType::CAA, "0 issue \"ca.example.net\"").as_deref(),
            Some("0 issue \"ca.example.net\"")
        );
        // Any tag: one the page does not list was stored and served on 2026-12-07.
        assert_eq!(
            send(RecordType::CAA, "0 issuemail \"ca.example.net\"").as_deref(),
            Some("0 issuemail \"ca.example.net\"")
        );
        // TXT: the escapes of the canonical text, `\DDD` for an octet outside printable ASCII.
        assert_eq!(
            send(RecordType::TXT, "\"say \\\"hi\\\"\"").as_deref(),
            Some("\"say \\\"hi\\\"\"")
        );
        assert_eq!(
            write_content(
                RecordType::TXT,
                &crate::record::Txt::new("caf\u{e9} \\".as_bytes())
                    .unwrap()
                    .to_data()
                    .unwrap()
            )
            .as_deref(),
            Some("\"caf\\195\\169 \\\\\"")
        );
        // No escape is established for another type.
        assert_eq!(send(RecordType::CAA, "0 issue \"a\\\\b\""), None);
        // An escaped quote in a CAA value was observed to be accepted and served as written.
        assert_eq!(
            send(
                RecordType::CAA,
                "0 issue \"ca.example.net; account=\\\"x\\\"\""
            )
            .as_deref(),
            Some("0 issue \"ca.example.net; account=\\\"x\\\"\"")
        );
        assert_eq!(send(RecordType::SOA, "a. b. 1 2 3 4 5"), None);
        assert_eq!(
            send(RecordType::TLSA, "3 1 1 0A1B").as_deref(),
            Some("3 1 1 0a1b")
        );
        let long = format!("\"{}\"", "a".repeat(1100));
        assert_eq!(send(RecordType::TXT, &long), None);
        let fits = format!("\"{}\"", "a".repeat(1000));
        assert!(send(RecordType::TXT, &fits).is_some());
        assert_eq!(
            send(RecordType::ANAME, "Target.Example.net").as_deref(),
            Some("target.example.net.")
        );
    }
}
