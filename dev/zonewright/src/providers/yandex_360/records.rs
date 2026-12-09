//! Record-level operations: the `PerRecord` shape of the record layer (`crate::rrsets`) over the
//! record API, the listing of a domain, and the mapping between the API's record fields and
//! `RecordData`.
//!
//! The native unit is the individual record with an identifier, hence the per-record shape,
//! `Preconditions::ReadThenWrite` and no `atomic_rrset_write`: replacing an rrset is several
//! requests, creates first and deletes last (the record layer decides the order). The record
//! layer does the checks, takes the per-name lock, reads, evaluates the expectation and computes
//! the requests; this file turns them into the API's calls:
//!
//! - read: `GET …/dns`, every page (the listing has no filter by name or type), an exact name and
//!   type match on the client's side, each stated name read as relative to the domain
//!   (`api::owner`);
//! - create: `POST …/dns`, sent once, with the name relative to the domain (`@` for the apex,
//!   see `api::write_name`), the type's fields and the TTL the layer chose (the API requires a
//!   TTL, so the configured one stands in when the set's TTL was not reported). A create the
//!   API refuses with `400` is followed by a new read of the name: the API answers a record that
//!   exists already exactly as it answers an invalid one, so the refusal counts as done when
//!   the value is at the name (another writer created it after the read), and is the error
//!   otherwise;
//! - update: `POST …/dns/{recordId}` (the edit call), sent once, with the type, the name, the TTL
//!   and the type's fields: the record's own as read for a TTL change, the new value for a CNAME
//!   replaced in place. A `404` means the record went away after the read: nothing was written,
//!   `Error::Conflict`, and the caller's repeat reads again;
//! - delete: `DELETE …/dns/{recordId}`, repeated by the transport (idempotent). A `404` counts as
//!   done only when a new read finds no record with the value at the name: the domain may have
//!   been deleted and created again with the value under a new identifier.
//!
//! # Fields per type
//!
//! Source of every row: the API reference, opened for this client on 2026-11-14 —
//! "Create", <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Create>
//! (request body), "List", <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_List>
//! (`v1Record`) and "Edit",
//! <https://yandex.ru/dev/api360/doc/ru/ref/DomainDNSService/DomainDNSService_Edit.md> (request
//! body). The type enum of all three is `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `SRV`, `NS`, `CAA`.
//! Each row was observed against the live API of Yandex 360 on 2026-12-06 (one create per
//! type with the fields shown, the listing afterwards, and the answers of the domain's two name
//! servers about seven minutes later); the notes say what was seen.
//!
//! | Type  | API fields → canonical text                          | Edit | Note |
//! | ----- | ---------------------------------------------------- | ---- | ---- |
//! | A     | `address`                                            | yes  |      |
//! | AAAA  | `address`                                            | yes  |      |
//! | CNAME | `target`                                             | yes  | (1)  |
//! | NS    | `target`                                             | yes  | (2)  |
//! | MX    | `<preference> <exchange>`                            | yes  | (1)  |
//! | SRV   | `<priority> <weight> <port> <target>`                | yes  | (1)  |
//! | CAA   | `<flag> <tag> "<value>"`                             | yes  | (3)  |
//! | TXT   | `text`                                               | yes  | (4)  |
//!
//! (1) Host names. Written absolute with the trailing dot, and read as absolute names with or
//! without it. Observed: a CNAME `target` and an MX `exchange` sent with the trailing dot were
//! stored and listed as sent; sent without it (`target.example.net`, and the single label
//! `www`) they were stored and listed with a dot appended (`target.example.net.`, `www.`), and
//! the name servers served `www.` as the target. So the API takes a name without a dot as
//! absolute, never as relative to the domain, and never lists one without the dot. An SRV
//! `target` was sent with the dot only, and was listed and served as sent. Observed against the
//! live API of Yandex 360 on 2026-12-07 (the `forms` probe of plain requests): `@` sent as a
//! CNAME `target` or an MX `exchange` was stored, listed and served as `.`, the root, not as the
//! domain, so the client never sends `@` in a value; a target inside the domain and the domain
//! itself, sent absolute with the dot, were stored, listed and served as sent, for CNAME, MX,
//! NS and SRV; a target in upper case and an AAAA address in upper case were listed in lower
//! case; three A records of one name were listed in the order of their creates. Observed
//! against the live API of Yandex 360 on 2026-12-07 (the `tails-values` probe of plain
//! requests): the root `.` as a CNAME `target`, an MX `exchange` (preference 0, a null MX) and
//! an SRV `target` (`0 0 0 .`, "no service") was stored, listed and served as sent; an SRV and
//! an NS `target` without the trailing dot were stored with one appended, as a CNAME's is.
//!
//! (2) NS. Observed: `{"type":"NS","name":...,"target":"ns.example.net.","ttl":300}` was
//! answered `200` and listed with `target`; the same record with `nsdname` in place of
//! `target`, and one with no value field, were refused with `400` "target missing". No page of
//! the reference names the field. The NS set at the apex is not written (design section 3.4);
//! the observed domain's listing held no NS record at the apex. Observed against the live API
//! of Yandex 360 on 2026-12-07 (the `tails-values` probe): both name servers answer a question
//! at or below a delegated name with a referral, without the AA flag, the NS set in the
//! authority section.
//!
//! (3) CAA. Observed: `{"type":"CAA",...,"flag":0,"tag":"issue","value":"letsencrypt.org"}` was
//! answered `200`, listed with the same three fields, the value without quotes, and served as
//! `0 issue "letsencrypt.org"`. The pages disagree with this twice, and the code follows the
//! observation: they describe `value` as "enclosed in double quotes", and they say the edit
//! request has no CAA fields. Observed against the live API of Yandex 360 on 2026-12-07 (the
//! `caa` probe of plain requests, and `live_yandex_360_assumptions`):
//! - a value sent between double quotes (`"ca.example.net"`) was accepted with the quotes as
//!   part of the value: listed escaped and without its last quote (`\"ca.example.net\`), as a
//!   TXT text is, and served as `0 issue "\"ca.example.net\""`. So the value is sent as it
//!   is, without quotes, and a listed value is read in the escapes of a TXT text;
//! - an edit with `flag`, `tag` and `value` restated and another `ttl` was `200`, listed and
//!   served with the new TTL and the same value; an edit with another value was `200` as well;
//!   an edit without the CAA fields was refused, `400` "flag invalid". So an edit of a CAA
//!   record states its three fields, as for every other type;
//! - the tags `issue`, `issuewild` and `iodef` and the flags 0, 1 and 128 were accepted; the
//!   tag `tbs` and the tag `ISSUE` were refused, `400` "tag invalid";
//! - values with `;` alone, `=` alone, `;` and `=` (`ca.example.net;account=zwlive`) were
//!   accepted and served as sent; every value with a space was refused, `400` "value invalid"
//!   (`ca.example.net; account=zwlive`, `ca.example.net zwlive`, and on 2026-12-06
//!   `ca.example.net; account=zw-live` with the flag 128 and the tag `issuewild`).
//!
//! Observed against the live API of Yandex 360 on 2026-12-07 (the `tails-values` probe of plain
//! requests): the flags 2, 64, 127, 129 and 255 were accepted and served, 256 was refused,
//! `400` "flag invalid"; a value with a backslash inside (`ca\zwprobe`) and one with a double
//! quote inside (`ca"zwprobe`) were stored, listed escaped as a TXT text is (`ca\\zwprobe`,
//! `ca\"zwprobe`) and served as sent; a value with text outside ASCII (`cé.example.net`) was
//! stored, listed and served as its A-label (`xn--c-bga.example.net`), so the client does not
//! send text outside ASCII, which would not come back as it was given.
//!
//! (4) TXT. See [`read_text`] and [`unsendable_text`]: the value is sent as it is and listed
//! in an escaped form without quotes around it.
//!
//! A TLSA record was refused with `400` "invalid type"; the client offers no type outside the
//! enum. A type name the client does not know is reported in a listing's `skipped`.
//!
//! Writing stays within what was observed or documented, and `RrsetBase::can_send` refuses
//! everything else with `Error::InvalidInput` before any write:
//!
//! - host names: never with a backslash escape; the root (`.`) only as a CNAME target, as the
//!   exchange of a null MX (`0 .`) and as the target of an SRV "no service" (`0 0 0 .`), the
//!   forms observed (note 1), not with other numbers and not as an NS target: observed against
//!   the live API of Yandex 360 on 2026-12-08 (the `apex` probe), an NS record with the target
//!   `.` was stored, and both name servers answered SERVFAIL for its name;
//! - CAA: flag 0 to 255, one of the tags `issue`, `issuewild` and `iodef` (the API refuses
//!   others, note 3), and a value of printable ASCII without a space (refused by the API, note
//!   3), not empty and not ending with `"` (the listing drops a last quote, note 3);
//! - TXT: what [`unsendable_text`] refuses.
//!
//! The API documents no disabled record, no comment and no other attribute the model does not
//! carry, and the listings observed held none; the per-record TTL is the one, and the layer
//! keeps it: a write without a TTL leaves every record's own, a write with one sets it on every
//! record (design section 3.6). An edit that changes only the TTL states the record's value
//! again, as a create would state it ([`kept_fields`]): the fields as they were read, except
//! the `text` of a TXT record, which the listing states escaped and a write takes as it is, so
//! the edit sends the decoded text, and so does the edit of a CAA record with its value. A TXT
//! or CAA record whose listed text the client cannot decode cannot be given another
//! TTL: the write is refused with `Error::InvalidInput` after the read and before any write, and
//! the set has to be deleted and created again.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{Caa, Mx, RecordData, RecordType, RrsetTtl, Srv, Ttl, Txt, TxtDialect};
use crate::redact::Detail;
use crate::rrsets::{
    self, Listing, Neighbors, PerRecord, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored,
};

use super::api::{Created, Fields, NewRecord, Record, Written, is_owner, owner, write_name};
use super::client::Yandex360;

/// The dialect argument of `RecordData::from_provider` for the types other than TXT, whose
/// text it does not touch. TXT text has this API's own form and is read by [`read_text`].
const NOT_TXT: TxtDialect = TxtDialect::Raw;

/// The longest TXT value the client sends, in octets: one character-string, the API's limit.
// Observed against the live API of Yandex 360 on 2026-12-06 (a create of a TXT record with a
// text of 300 letters `a`): refused, `400`, code 3, "Некорректный запрос.". Observed against the
// live API of Yandex 360 on 2026-12-07 (the `tails-txt` probe of plain requests): 255 octets (127
// two-octet characters and one ASCII letter) were stored and served; 256, 257, 270 and 299 ASCII
// letters, and 128 two-octet characters (256 octets), were refused the same way. The limit
// counts octets.
const MAX_TEXT: usize = 255;

/// The CAA tags the client sends: those the API was seen to accept.
// Observed against the live API of Yandex 360 on 2026-12-07 (the `caa` probe of plain requests):
// `issue`, `issuewild` and `iodef` were accepted; `tbs` and `ISSUE` were refused, `400`, code 3,
// "tag invalid" (module documentation, note 3).
const CAA_TAGS: &[&str] = &["issue", "issuewild", "iodef"];

/// Whether the client maps the fields of `rtype` (see the module documentation).
fn mapped(rtype: RecordType) -> bool {
    [
        RecordType::A,
        RecordType::AAAA,
        RecordType::CNAME,
        RecordType::NS,
        RecordType::MX,
        RecordType::SRV,
        RecordType::CAA,
        RecordType::TXT,
    ]
    .contains(&rtype)
}

// ---- Reading -------------------------------------------------------------------------------------

/// A value as the API returned it, for a type the client maps: canonical where the type's fields
/// parse, non-canonical otherwise (design section 4.9).
pub(super) fn read_record(rtype: RecordType, record: &Record) -> RecordData {
    let fields = &record.fields;
    match rtype {
        RecordType::A | RecordType::AAAA => read_address(rtype, fields),
        RecordType::CNAME | RecordType::NS => read_target(rtype, fields),
        RecordType::MX => read_mx(fields),
        RecordType::SRV => read_srv(fields),
        RecordType::CAA => read_caa(fields),
        _ => read_txt(fields),
    }
}

/// A string field, or the empty text when it is absent or not a string.
fn text(field: Option<&Value>) -> &str {
    Fields::text_of(field).unwrap_or_default()
}

/// A field as it is shown in non-canonical data: a string as itself, anything else as JSON.
fn shown(field: Option<&Value>) -> String {
    match field {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// A and AAAA: the address in `address`.
// Source: Create, List: `address`, "address for an A or AAAA record".
fn read_address(rtype: RecordType, fields: &Fields) -> RecordData {
    RecordData::from_provider(rtype, text(fields.address.as_ref()), None, NOT_TXT)
}

/// CNAME and NS: the name in `target`, absolute with or without its trailing dot.
// Source: Create, List: `target`, "target for a CNAME or SRV record".
// Observed against the live API of Yandex 360 on 2026-12-06 (module documentation, notes 1
// and 2): the listing states the target of a CNAME and of an NS record in `target`, always
// with the trailing dot.
fn read_target(rtype: RecordType, fields: &Fields) -> RecordData {
    RecordData::from_provider(rtype, text(fields.target.as_ref()), None, NOT_TXT)
}

/// MX: `preference` and the exchange in `exchange`.
// Source: Create, List: `exchange` ("EXCHANGE for an MX record"), `preference` ("PREFERENCE for an
// MX record", an integer).
fn read_mx(fields: &Fields) -> RecordData {
    let exchange = text(fields.exchange.as_ref());
    match Fields::number_of(fields.preference.as_ref()) {
        Some(preference) => RecordData::from_provider(
            RecordType::MX,
            &format!("{preference} {exchange}"),
            None,
            NOT_TXT,
        ),
        None => {
            RecordData::non_canonical(&format!("{} {exchange}", shown(fields.preference.as_ref())))
        }
    }
}

/// SRV: `priority`, `weight`, `port` and the target name in `target`.
// Source: Create, List: `priority`, `weight`, `port` ("priority / weight / port for an SRV
// record", integers) and `target`.
fn read_srv(fields: &Fields) -> RecordData {
    let target = text(fields.target.as_ref());
    let numbers = (
        Fields::number_of(fields.priority.as_ref()),
        Fields::number_of(fields.weight.as_ref()),
        Fields::number_of(fields.port.as_ref()),
    );
    match numbers {
        (Some(priority), Some(weight), Some(port)) => RecordData::from_provider(
            RecordType::SRV,
            &format!("{priority} {weight} {port} {target}"),
            None,
            NOT_TXT,
        ),
        _ => RecordData::non_canonical(&format!(
            "{} {} {} {target}",
            shown(fields.priority.as_ref()),
            shown(fields.weight.as_ref()),
            shown(fields.port.as_ref()),
        )),
    }
}

/// CAA: `flag`, `tag` and the value in `value`.
///
/// The value is the property value itself, without quotes around it, in the escaped form of a
/// listed TXT text ([`read_text`]): `\"` is a quote and `\\` a backslash of the value. A value
/// that is not in that form (a quote without its backslash, the escaped form of a value that
/// ended with a quote, whose last quote the listing drops) is kept as non-canonical data.
// Source: Create, List: `flag` ("flag for a CAA record", an integer), `tag` ("tag for a CAA
// record"), `value` ("a CAA record enclosed in double quotes, for example `"ca.example.net"`").
// Observed against the live API of Yandex 360 on 2026-12-06 (module documentation, note 3): a
// value sent without quotes is listed without quotes.
fn read_caa(fields: &Fields) -> RecordData {
    let tag = text(fields.tag.as_ref());
    let value = text(fields.value.as_ref());
    let opaque =
        || RecordData::non_canonical(&format!("{} {tag} {value}", shown(fields.flag.as_ref())));
    let Some(flag) = Fields::number_of(fields.flag.as_ref()) else {
        return opaque();
    };
    let Ok(flags) = u8::try_from(flag) else {
        return opaque();
    };
    let Some(decoded) = caa_value(value) else {
        return opaque();
    };
    let caa = Caa {
        flags,
        tag: tag.to_owned(),
        value: decoded.into_bytes(),
    };
    caa.to_data().unwrap_or_else(|_| opaque())
}

/// The value of a listed CAA record, decoded from the listing's escaped form ([`read_text`]):
/// `None` for text that is not in that form or does not decode to text.
// Observed against the live API of Yandex 360 on 2026-12-07 (module documentation, note 3): a
// CAA value is listed in the escapes of a TXT text.
fn caa_value(listed: &str) -> Option<String> {
    let decoded = read_text(listed)?;
    decoded.as_str().map(str::to_owned)
}

/// TXT: the value in `text`, in the listing's escaped form ([`read_text`]); text that is not in
/// that form is kept as non-canonical data.
// Source: Create, List: `text`, "content of a TXT record".
fn read_txt(fields: &Fields) -> RecordData {
    let listed = text(fields.text.as_ref());
    read_text(listed)
        .and_then(|txt| txt.to_data().ok())
        .unwrap_or_else(|| RecordData::non_canonical(listed))
}

/// Decodes the `text` of a listed TXT record: the value in an escaped form without quotes
/// around it, in which `\"` is a quote, `\\` a backslash and `\DDD` the octet with that decimal
/// value, and every other character stands for itself.
///
/// `None` for text that is not in that form, which the caller keeps as a value it cannot read:
/// a quote without a backslash before it, a backslash followed by one or two digits or by a
/// number above 255, and a backslash at the very end. The last is what the API lists for a
/// value that ends with a quote (below); the client does not write such values
/// ([`unsendable_text`]) and does not guess at one it finds.
// Observed against the live API of Yandex 360 on 2026-12-06 (creates of TXT records with the
// texts shown, the listing afterwards, and the answers of the domain's two name servers about
// seven minutes later). The API takes the text itself, as lego sends it
// (providers/dns/yandex360/yandex360.go lines 127 to 132), and lists it escaped:
//
//   sent                 listed                     served
//   plain                plain                      "plain"
//   two words            two words                  "two words"
//   semi; colon          semi; colon                "semi; colon"
//   a  b (two spaces)    a  b                       "a  b"
//   in"ner               in\"ner                    "in\"ner"
//   back\slash           back\\slash                "back\\slash"
//   юникод               \209\142\208\189...        "\209\142\208\189..." (the UTF-8 octets)
//   "quoted"             \"quoted\                  "\"quoted\""
//
// So the name servers serve the octets that were sent, and the listing states them in the
// escapes of zone-file text without the quotes around it. The last row is the exception: the
// listed form of a text that ends with a quote lacks that quote and ends with a lone
// backslash, while the name servers serve the text whole. Observed against the live API of
// Yandex 360 on 2026-12-07 (the `tails-txt` probe): `a""` was listed as `a\"\`, its last quote
// dropped in the same way; such text is not decoded.
// The listing states `;` as it is (`zwprobe;`, 2026-12-07). An escape of another character
// (`\;`) was not observed; it is read as that character, its
// meaning in zone-file text.
pub(super) fn read_text(listed: &str) -> Option<Txt> {
    let bytes = listed.as_bytes();
    let mut data = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    loop {
        match rest {
            [] => break,
            [b'"', ..] => return None,
            [b'\\', a, b, c, tail @ ..] if a.is_ascii_digit() => {
                if !b.is_ascii_digit() || !c.is_ascii_digit() {
                    return None;
                }
                // Three decimal digits: at most 999, which a `u16` holds.
                let value = [a, b, c]
                    .iter()
                    .fold(0u16, |value, digit| value * 10 + u16::from(*digit & 0x0f));
                data.push(u8::try_from(value).ok()?);
                rest = tail;
            }
            [b'\\', escaped, tail @ ..] if !escaped.is_ascii_digit() => {
                data.push(*escaped);
                rest = tail;
            }
            [b'\\', ..] => return None,
            [other, tail @ ..] => {
                data.push(*other);
                rest = tail;
            }
        }
    }
    Txt::new(data).ok()
}

/// Why the client does not send `value` as the text of a TXT record, or `None` when it does.
///
/// Sent is what the API was seen to store, list and serve unchanged, octet for octet: 1 to
/// 255 octets of valid UTF-8, without white space or a control character at either end and
/// without a quote at the end. Spaces, tabs, newlines and the control characters U+0001 to
/// U+001F inside, semicolons, quotes and backslashes elsewhere and text outside ASCII are all
/// sent as they are; U+0000, U+007F and the controls U+0080 to U+009F, which were not tried, are
/// refused.
// Observed against the live API of Yandex 360 on 2026-12-06 (creates of TXT records, the
// listing afterwards and the name servers' answers; see [`read_text`] for the texts that came
// back unchanged):
// - ` lead and trail ` (a space at each end) was stored, listed and served as
//   `lead and trail`: the API removes spaces at the ends, so the value would not be the one
//   asked for. A tab at either end was removed the same way (2026-12-07); other white space
//   at the ends was not tried and is refused with them;
// - `"quoted"` was served whole but listed as `\"quoted\`, without its last quote, so a value
//   that ends with a quote cannot be read back and compared;
// - a text of 300 characters was refused (see [`MAX_TEXT`]).
// Observed against the live API of Yandex 360 on 2026-12-07 (the `tails-txt` probe of plain
// requests): an empty text and one of three spaces were refused, `400` "text missing"; a tab at
// the start or the end was removed as a space is; a tab, a newline and U+0001 inside were
// stored, listed as `\009`, `\010` and `\001` and served; `a""` was listed as `a\"\`
// (without its last quote, as for one quote) and served whole; a backslash at the end and a
// quote at the start were stored, listed escaped and served as sent.
// Not observed, and therefore not sent: U+0000, U+007F and U+0080 to U+009F, and octets that
// are not UTF-8 (the request is JSON, which cannot carry them); a control character other than
// a tab at either end (U+0001 was seen only inside a text, and a tab at an end was removed).
pub(super) fn unsendable_text(value: &Txt) -> Option<&'static str> {
    let Some(text) = value.as_str() else {
        return Some(
            "the provider takes a TXT value as text in a JSON request, which cannot carry \
             octets that are not UTF-8",
        );
    };
    if text.is_empty() {
        return Some("the provider refuses an empty TXT value (\"text missing\")");
    }
    if text.len() > MAX_TEXT {
        return Some("the provider refuses a TXT value longer than 255 octets");
    }
    if text.starts_with(char::is_whitespace) || text.ends_with(char::is_whitespace) {
        return Some(
            "the provider removes spaces at the start and the end of a TXT value, so the value \
             stored would not be the one given",
        );
    }
    if text.starts_with(char::is_control) || text.ends_with(char::is_control) {
        return Some(
            "how the provider stores a control character at the start or the end of a TXT value \
             is not established",
        );
    }
    if text.ends_with('"') {
        return Some(
            "the provider's listing states a TXT value that ends with a double quote without \
             that quote, so the value could not be read back",
        );
    }
    if text
        .chars()
        .any(|c| c.is_control() && !('\u{1}'..='\u{1f}').contains(&c))
    {
        return Some(
            "how the provider stores U+0000, U+007F and the controls U+0080 to U+009F in a TXT \
             value is not established",
        );
    }
    None
}

// ---- Writing -------------------------------------------------------------------------------------

/// The API's fields for a canonical value of `rtype`, or `None` when the client cannot send it
/// (see the module documentation).
pub(super) fn encode(rtype: RecordType, data: &RecordData) -> Option<Fields> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        RecordType::A | RecordType::AAAA => write_address(data),
        RecordType::CNAME | RecordType::NS => write_target(rtype, data),
        RecordType::MX => write_mx(data),
        RecordType::SRV => write_srv(data),
        RecordType::CAA => write_caa(data),
        RecordType::TXT => write_txt(data),
        _ => None,
    }
}

fn string(text: String) -> Option<Value> {
    Some(Value::String(text))
}

fn number(value: impl Into<u64>) -> Option<Value> {
    Some(Value::from(value.into()))
}

/// A and AAAA: the canonical address as `address`.
// Source: Create: `address`, "address for an A or AAAA record".
fn write_address(data: &RecordData) -> Option<Fields> {
    Some(Fields {
        address: string(data.as_str().to_owned()),
        ..Fields::default()
    })
}

/// CNAME and NS: the target, absolute with its trailing dot, as `target`.
// Source: Create: `target`, "target for a CNAME or SRV record".
// Observed against the live API of Yandex 360 on 2026-12-06 (module documentation, notes 1
// and 2): a target with the trailing dot is stored as sent, for a CNAME and for an NS record;
// one without it gets a dot appended, so the dot is what makes the request say what is stored.
fn write_target(rtype: RecordType, data: &RecordData) -> Option<Fields> {
    let target = TargetName::parse(data.as_str()).ok()?;
    Some(Fields {
        target: string(host(&target, rtype == RecordType::CNAME)?),
        ..Fields::default()
    })
}

/// MX: the preference as `preference`, the exchange, absolute with its trailing dot, as
/// `exchange`.
// Source: Create: `exchange`, `preference`.
// Observed against the live API of Yandex 360 on 2026-12-06 (module documentation, note 1): an
// exchange with the trailing dot is stored, listed and served as sent.
// The root only in a null MX, preference 0: the form observed (module documentation, note 1).
fn write_mx(data: &RecordData) -> Option<Fields> {
    let mx = Mx::from_data(data).ok()?;
    Some(Fields {
        exchange: string(host(&mx.exchange, mx.preference == 0)?),
        preference: number(mx.preference),
        ..Fields::default()
    })
}

/// SRV: `priority`, `weight`, `port`, and the target, absolute with its trailing dot, as
/// `target`.
// Source: Create: `priority`, `weight`, `port`, `target`.
// Observed against the live API of Yandex 360 on 2026-12-06 (a create of
// `{"type":"SRV",...,"target":"sip.example.net.","port":5060,"priority":10,"weight":20}`):
// `200`, listed with the same four fields and served as `10 20 5060 sip.example.net.`.
// The root only in an SRV "no service", `0 0 0 .`: the form observed (module documentation,
// note 1).
fn write_srv(data: &RecordData) -> Option<Fields> {
    let srv = Srv::from_data(data).ok()?;
    let no_service = srv.priority == 0 && srv.weight == 0 && srv.port == 0;
    Some(Fields {
        target: string(host(&srv.target, no_service)?),
        priority: number(srv.priority),
        weight: number(srv.weight),
        port: number(srv.port),
        ..Fields::default()
    })
}

/// CAA: `flag`, `tag`, and the value itself, without quotes, as `value`; `None` for a tag
/// other than [`CAA_TAGS`], for a value with a space or outside printable ASCII, and for one
/// that ends with `"`.
// Source: Create: `flag`, `tag`, `value` ("a CAA record enclosed in double quotes, for example
// `"ca.example.net"`").
// Observed against the live API of Yandex 360 on 2026-12-06 and 2026-12-07 (module
// documentation, note 3): the value sent without quotes was stored, listed without quotes and
// served as the property value; quotes sent around it became part of the value; a value with a
// space was refused, "value invalid", and a tag other than these three, "tag invalid"; a quote
// or a backslash inside was stored and served as sent.
fn write_caa(data: &RecordData) -> Option<Fields> {
    let caa = Caa::from_data(data).ok()?;
    let plain = !caa.value.is_empty()
        && caa.value.iter().all(|b| (0x21..=0x7e).contains(b))
        && caa.value.last() != Some(&b'"');
    if !plain || !CAA_TAGS.contains(&caa.tag.as_str()) {
        return None;
    }
    let value = String::from_utf8(caa.value).ok()?;
    Some(Fields {
        flag: number(caa.flags),
        tag: string(caa.tag),
        value: string(value),
        ..Fields::default()
    })
}

/// TXT: the value itself as `text`, for every value [`unsendable_text`] lets through.
// Source: Create: `text`; lego yandex360.go lines 127 to 132.
fn write_txt(data: &RecordData) -> Option<Fields> {
    let txt = Txt::from_data(data).ok()?;
    if unsendable_text(&txt).is_some() {
        return None;
    }
    Some(Fields {
        text: string(txt.as_str()?.to_owned()),
        ..Fields::default()
    })
}

/// A host name: absolute with its trailing dot; `None` for a name whose canonical text needs a
/// backslash escape, and for the root unless `root` (module documentation, note 1).
fn host(name: &TargetName, root: bool) -> Option<String> {
    let text = name.as_str();
    ((root || !name.is_root()) && !text.contains('\\')).then(|| text.to_owned())
}

// ---- The record layer ----------------------------------------------------------------------------

impl RrsetBase for Yandex360 {
    fn provider(&self) -> ProviderId {
        ProviderId::Yandex360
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

/// The fields of an edit that keeps the value of `record` and changes its TTL: what a create
/// of the same record would send.
///
/// For every type but TXT these are the fields as the listing stated them. The `text` of a TXT
/// record is listed escaped and taken as it is by a write, so the edit sends the decoded text;
/// sending the listed form would store its backslashes as part of the value. A text the client
/// cannot decode ([`read_text`]) has no form it could send, and neither has a CAA value listed
/// with a quote or a backslash, which the API states escaped (module documentation, note 3):
/// both are `Error::InvalidInput`.
// Source: Edit, request body: `text` among its fields, no `flag`, `tag` or `value`; the live API
// takes and requires them (module documentation, note 3).
// Observed against the live API of Yandex 360 on 2026-12-06 (creates of TXT records and the
// listing afterwards, see [`read_text`]): a create takes `text` as the value itself and the
// listing states it escaped. An edit takes `text` the same way: the run of
// `live_yandex_360_assumptions` of that day changed the TTL of a TXT set with a quote, a
// backslash and text outside ASCII by edits carrying the decoded values, and the set read back
// equal and was served so by the name servers. Observed against the live API of Yandex 360 on
// 2026-12-07 (the `caa` probe of plain requests): an edit of a CAA record with its `flag`, `tag`
// and `value` restated and another `ttl` was `200`, and the record kept its value; without the
// CAA fields it was refused, `400` "flag invalid".
fn kept_fields(rtype: RecordType, record: &Record) -> Result<Fields, Error> {
    let refused = |text: &'static str| Error::InvalidInput {
        detail: Detail::constant(text),
        code: None,
        maybe_applied: false,
    };
    if rtype == RecordType::CAA {
        let Some(value) = Fields::text_of(record.fields.value.as_ref()).and_then(caa_value) else {
            return Err(refused(
                "the provider lists a CAA record of this rrset in a form the client cannot read \
                 back as the value (a value that ends with a double quote is listed without it), \
                 so its TTL cannot be changed in place; delete the rrset and create it again",
            ));
        };
        return Ok(Fields {
            value: string(value),
            ..record.fields.for_edit()
        });
    }
    if rtype != RecordType::TXT {
        return Ok(record.fields.for_edit());
    }
    let decoded = record.text().and_then(read_text);
    let Some(text) = decoded.as_ref().and_then(Txt::as_str) else {
        return Err(refused(
            "the provider lists a TXT record of this rrset in a form the client cannot read \
             back as the value (a text that ends with a double quote is listed without it), so \
             its TTL cannot be changed in place; delete the rrset and create it again",
        ));
    };
    Ok(Fields {
        text: string(text.to_owned()),
        ..Fields::default()
    })
}

fn not_sendable() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider's encoding of this record data is not established, or the provider \
             would not store it as given",
        ),
        code: None,
        maybe_applied: false,
    }
}

impl Yandex360 {
    /// The TTL a write sends: the API requires one, so the configured TTL stands in when the
    /// layer has none.
    fn write_ttl(&self, ttl: Option<RrsetTtl>) -> u32 {
        ttl.and_then(RrsetTtl::explicit)
            .map_or(self.ttl, Ttl::as_secs)
    }
}

impl PerRecord for Yandex360 {
    /// The record as read: its identifier, and its fields for an edit that keeps them.
    type Handle = Record;
    /// The domain's name is the key of every path, so no identifier is carried; the read
    /// lists the whole domain and carries what else is at the name.
    type Context = Neighbors;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Record, Neighbors>, Error> {
        let all = self.api.records(zone).await?;
        let mut records = Vec::new();
        let mut others = Vec::new();
        for record in all {
            if !is_owner(&record.name, zone, name) {
                continue;
            }
            let stated = record.rtype.parse::<RecordType>().ok();
            if stated == Some(rtype) {
                records.push(record);
            } else {
                others.push(stated);
            }
        }
        // Every record of the domain is listed, and the API has no disabled records: the other
        // records of the name are all the data there besides this type.
        let neighbors = Neighbors::of(rtype, others);
        let records = records
            .into_iter()
            .map(|record| Stored {
                data: read_record(rtype, &record),
                // The API has no disabled records.
                enabled: true,
                ttl: record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok()),
                handle: record,
            })
            .collect();
        Ok(RecordsRead {
            context: neighbors,
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let fields = encode(rtype, data).ok_or_else(not_sendable)?;
        let ttl = match ttl {
            SetTtl::Requested(RrsetTtl::Explicit(ttl))
            | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
            // The API requires a TTL: the configured one for a new set, and for a set whose TTL
            // was not reported.
            SetTtl::Default
            | SetTtl::Requested(RrsetTtl::ProviderDefault)
            | SetTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => self.ttl,
        };
        let owner = write_name(name, zone)
            .ok_or_else(|| Error::name_outside_zone(name.clone(), zone.clone()))?;
        let type_name = rtype.to_string();
        let record = NewRecord {
            rtype: &type_name,
            name: owner,
            ttl,
            fields,
        };
        match self.api.create_record(zone, &record).await? {
            Created::Done => Ok(()),
            // The domain does not exist (any more): nothing was written.
            Created::NotFound => Err(Error::zone_not_found(zone.clone())),
            // Refused: because the record is invalid, or because it exists (the answer is the
            // same). The layer read the name before this create and did not find the value,
            // so it exists only if another writer created it since; a new read tells.
            Created::Refused(refusal) => {
                match <Self as PerRecord>::read(self, zone, name, rtype).await {
                    Ok(now) if now.records.iter().any(|r| &r.data == data) => Ok(()),
                    _ => Err(refusal),
                }
            }
        }
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        record: &Stored<Record>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        if update.enable {
            // Every record this client reads is enabled, so the layer never asks for this.
            return Err(Error::Protocol {
                detail: Detail::constant("the provider has no disabled records to enable"),
                maybe_applied: false,
            });
        }
        let fields = match update.data {
            Some(data) => encode(rtype, data).ok_or_else(not_sendable)?,
            None => kept_fields(rtype, &record.handle)?,
        };
        let owner = write_name(name, zone)
            .ok_or_else(|| Error::name_outside_zone(name.clone(), zone.clone()))?;
        let type_name = rtype.to_string();
        let edit = NewRecord {
            rtype: &type_name,
            name: owner,
            // The edit requires a TTL: the requested one, else the record's own as read, else
            // the configured one when the listing states none (`write_ttl`).
            ttl: self.write_ttl(update.ttl.or(record.ttl)),
            fields,
        };
        match self
            .api
            .edit_record(zone, record.handle.record_id, &edit)
            .await?
        {
            Written::Done => Ok(()),
            // The record, or the domain, went away after the read; nothing was written.
            Written::NotFound => Err(Error::Conflict {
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
        _context: &Neighbors,
        record: &Stored<Record>,
    ) -> Result<(), Error> {
        match self
            .api
            .delete_record(zone, record.handle.record_id)
            .await?
        {
            Written::Done => Ok(()),
            // The record is gone, or the domain is and was created again with the value under
            // a new identifier. Only a new read tells them apart (the record layer's rule for a
            // per-record API, design sections 3.5 and 3.8).
            Written::NotFound => {
                let now = <Self as PerRecord>::read(self, zone, name, rtype).await?;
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

    /// Refuses, before the first write, a plan with an edit the client does not send: a TTL
    /// change of a TXT or CAA record whose listed text or value it cannot decode
    /// ([`kept_fields`]).
    fn check_plan(
        &self,
        _zone: &DomainName,
        _name: &DomainName,
        rtype: RecordType,
        _context: &Neighbors,
        steps: &[Step<'_, Record>],
    ) -> Result<(), Error> {
        for step in steps {
            if let Step::Update { record, update } = step
                && update.data.is_none()
            {
                kept_fields(rtype, &record.handle)?;
            }
        }
        Ok(())
    }

    fn holds_cname(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_cname()
    }

    fn holds_other_data(&self, _rtype: RecordType, context: &Neighbors) -> Option<bool> {
        context.holds_other_data()
    }
}

// ---- Listing -------------------------------------------------------------------------------------

/// The records of one owner name and type, as the listing gathers them.
struct Group {
    name: Option<DomainName>,
    type_name: String,
    rtype: Option<RecordType>,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
}

impl Yandex360 {
    /// `list_rrsets`: every record of the domain, all pages, grouped by owner name and type.
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let all = self.api.records(zone).await?;
        let mut groups: BTreeMap<(String, String), Group> = BTreeMap::new();
        for record in &all {
            // `None` for a name that is not valid: skipped as `UnsupportedName`.
            let name = owner(&record.name, zone);
            let rtype = record.rtype.parse::<RecordType>().ok();
            // Spellings of one name or type that mean the same land in one group.
            let key = (
                name.as_ref()
                    .map_or_else(|| format!("raw:{}", record.name), |n| n.as_str().to_owned()),
                rtype.map_or_else(|| format!("raw:{}", record.rtype), |t| t.to_string()),
            );
            let ttl = record.ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok());
            let group = groups.entry(key).or_insert_with(|| Group {
                name,
                type_name: record.rtype.clone(),
                rtype,
                ttl: None,
                records: Vec::new(),
            });
            // The smallest TTL of the set (design section 3.6, `TtlSupport::PerRecord`).
            group.ttl = Listing::smallest_ttl([group.ttl, ttl]);
            if let Some(rtype) = rtype.filter(|&t| mapped(t)) {
                group.records.push(read_record(rtype, record));
            }
        }
        let mut listing = Listing::new(zone);
        for group in groups.into_values() {
            let type_name = group
                .rtype
                .map_or_else(|| group.type_name.clone(), |rtype| rtype.to_string());
            match group.rtype {
                Some(rtype) if mapped(rtype) => {
                    listing.push(group.name, &type_name, group.ttl, group.records);
                }
                // A type the client does not map, or that is no record type at all: reported,
                // never dropped. A name that is not valid, or not within the
                // zone, is reported under the zone's name, as `Listing::push` does.
                rtype => match group.name.filter(|n| n.is_within(zone)) {
                    None => listing.skip(zone.clone(), &type_name, SkipReason::UnsupportedName),
                    Some(name) => {
                        let reason = match rtype {
                            Some(_) => SkipReason::NotPlainRecords,
                            None => SkipReason::UnknownType,
                        };
                        listing.skip(name, &type_name, reason);
                    }
                },
            }
        }
        listing.finish(ProviderId::Yandex360)
    }
}

#[cfg(test)]
mod tests {
    use super::{encode, read_record, read_text, unsendable_text};
    use crate::providers::yandex_360::api::Record;
    use crate::record::{RecordData, RecordType, Txt};

    fn record(rtype: &str, fields: serde_json::Value) -> Record {
        let mut json = serde_json::json!({
            "recordId": 1, "type": rtype, "name": "www", "ttl": 300
        });
        if let (Some(target), Some(extra)) = (json.as_object_mut(), fields.as_object()) {
            for (k, v) in extra {
                target.insert(k.clone(), v.clone());
            }
        }
        serde_json::from_value(json).unwrap()
    }

    fn read(rtype: RecordType, fields: serde_json::Value) -> RecordData {
        read_record(rtype, &record(&rtype.to_string(), fields))
    }

    fn data(rtype: RecordType, text: &str) -> RecordData {
        RecordData::parse(rtype, text).unwrap()
    }

    fn txt(value: &str) -> Txt {
        Txt::new(value.as_bytes()).unwrap()
    }

    #[test]
    fn each_type_reads_into_canonical_text() {
        use serde_json::json;
        for (rtype, fields, canonical) in [
            (RecordType::A, json!({"address": "192.0.2.1"}), "192.0.2.1"),
            (
                RecordType::AAAA,
                json!({"address": "2001:DB8:0::1"}),
                "2001:db8::1",
            ),
            (
                RecordType::CNAME,
                json!({"target": "Target.example.net"}),
                "target.example.net.",
            ),
            (
                RecordType::CNAME,
                json!({"target": "target.example.net."}),
                "target.example.net.",
            ),
            // The single label the API stored with a dot appended.
            (RecordType::CNAME, json!({"target": "www."}), "www."),
            (
                RecordType::NS,
                json!({"target": "ns.example.net."}),
                "ns.example.net.",
            ),
            (
                RecordType::MX,
                json!({"exchange": "mx.yandex.net.", "preference": 10}),
                "10 mx.yandex.net.",
            ),
            (
                RecordType::SRV,
                json!({"target": "domain-xmpp.yandex.net.", "priority": 20, "weight": 0, "port": 5222}),
                "20 0 5222 domain-xmpp.yandex.net.",
            ),
            (
                RecordType::SRV,
                json!({"target": "sip.example.org", "priority": 1, "weight": 5, "port": 5060}),
                "1 5 5060 sip.example.org.",
            ),
            // The value as the API was seen to list it: without quotes.
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "letsencrypt.org"}),
                "0 issue \"letsencrypt.org\"",
            ),
            (
                RecordType::CAA,
                json!({"flag": 128, "tag": "IODEF", "value": "mailto:sec@example.org"}),
                "128 iodef \"mailto:sec@example.org\"",
            ),
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "ca.example.net; account=1"}),
                "0 issue \"ca.example.net; account=1\"",
            ),
            // A backslash and a quote inside, listed escaped as the live API listed them on
            // 2026-12-07.
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "ca\\\\zwprobe"}),
                "0 issue \"ca\\\\zwprobe\"",
            ),
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "ca\\\"zwprobe"}),
                "0 issue \"ca\\\"zwprobe\"",
            ),
            (
                RecordType::CAA,
                json!({"flag": 255, "tag": "issue", "value": "ca.example.net"}),
                "255 issue \"ca.example.net\"",
            ),
            (
                RecordType::MX,
                json!({"exchange": ".", "preference": 0}),
                "0 .",
            ),
            (
                RecordType::SRV,
                json!({"target": ".", "priority": 0, "weight": 0, "port": 0}),
                "0 0 0 .",
            ),
            (
                RecordType::TXT,
                json!({"text": "v=spf1 redirect=_spf.yandex.net"}),
                "\"v=spf1 redirect=_spf.yandex.net\"",
            ),
            (
                RecordType::TXT,
                json!({"text": "in\\\"ner"}),
                "\"in\\\"ner\"",
            ),
        ] {
            let got = read(rtype, fields.clone());
            assert!(got.is_canonical(), "{rtype} {fields}");
            assert_eq!(got.as_str(), canonical, "{rtype} {fields}");
        }
    }

    #[test]
    fn unparseable_fields_are_non_canonical() {
        use serde_json::json;
        for (rtype, fields, kept) in [
            (
                RecordType::A,
                json!({"address": "not an address"}),
                "not an address",
            ),
            (RecordType::A, json!({}), ""),
            (RecordType::CNAME, json!({"target": "@"}), "@"),
            (RecordType::NS, json!({"nsdname": "ns.example.net."}), ""),
            (
                RecordType::MX,
                json!({"exchange": "mail.example.org"}),
                "mail.example.org",
            ),
            (
                RecordType::MX,
                json!({"exchange": "mail.example.org", "preference": 70000}),
                "70000 mail.example.org",
            ),
            (
                RecordType::MX,
                json!({"exchange": "mail.example.org", "preference": "10"}),
                "10 mail.example.org",
            ),
            (
                RecordType::SRV,
                json!({"target": "sip.example.org", "priority": 1, "port": 5060}),
                "1  5060 sip.example.org",
            ),
            (
                RecordType::CAA,
                json!({"flag": 300, "tag": "issue", "value": "ca.example.net"}),
                "300 issue ca.example.net",
            ),
            (
                RecordType::CAA,
                json!({"tag": "issue", "value": "ca.example.net"}),
                "issue ca.example.net",
            ),
            // A quote or a backslash in a value without quotes around it: not established.
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "a\"b"}),
                "0 issue a\"b",
            ),
            // The pages' form, quotes around the value, is not what the listing states: a
            // quote without its backslash is not in the listing's escaped form.
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "issue", "value": "\"ca.example.net\""}),
                "0 issue \"ca.example.net\"",
            ),
            (
                RecordType::CAA,
                json!({"flag": 0, "tag": "bad tag", "value": "ca.example.net"}),
                "0 bad tag ca.example.net",
            ),
            // TXT text that is not in the listing's escaped form.
            (
                RecordType::TXT,
                json!({"text": "\\\"quoted\\"}),
                "\\\"quoted\\",
            ),
            (
                RecordType::TXT,
                json!({"text": "\"quoted\" \"two\""}),
                "\"quoted\" \"two\"",
            ),
        ] {
            let got = read(rtype, fields.clone());
            assert!(!got.is_canonical(), "{rtype} {fields}");
            assert_eq!(got.as_str(), kept, "{rtype} {fields}");
        }
    }

    /// The listed forms observed at the live API on 2026-12-06 decode to the texts that were
    /// sent, which are the octets the name servers served.
    #[test]
    fn listed_txt_text_is_unescaped() {
        for (listed, sent) in [
            ("plain", "plain"),
            ("two words", "two words"),
            ("semi; colon", "semi; colon"),
            ("a  b", "a  b"),
            ("lead and trail", "lead and trail"),
            (r#"in\"ner"#, r#"in"ner"#),
            (r"back\\slash", r"back\slash"),
            (
                r"\209\142\208\189\208\184\208\186\208\190\208\180",
                "юникод",
            ),
            // Not observed: another escaped character, and octets outside ASCII as they are.
            (r"semi\; colon", "semi; colon"),
            ("юникод", "юникод"),
            (r#"\"starts with a quote"#, r#""starts with a quote"#),
            (r"ends with a backslash\\", r"ends with a backslash\"),
            ("", ""),
        ] {
            assert_eq!(read_text(listed), Some(txt(sent)), "{listed}");
        }
        // Octets that are not UTF-8 are octets all the same.
        assert_eq!(
            read_text(r"\255\000x"),
            Some(Txt::new(vec![255, 0, b'x']).unwrap())
        );
        for listed in [
            // What the API listed for the text `"quoted"`: its last quote is missing.
            r#"\"quoted\"#,
            r"x\",
            // A quote that is not escaped.
            r#""quoted""#,
            r#"in"ner"#,
            // Not a three-digit escape of an octet.
            r"\1",
            r"\12x",
            r"\256",
            r"\999",
        ] {
            assert_eq!(read_text(listed), None, "{listed}");
        }
    }

    #[test]
    fn txt_values_the_api_would_change_are_not_sent() {
        for sent in [
            "plain",
            "two words",
            "semi; colon",
            "a  b",
            r#"in"ner"#,
            r#""starts with a quote"#,
            r"back\slash",
            r"ends with a backslash\",
            "юникод",
            "v=spf1 include:_spf.example.net ~all",
            // Taken, listed escaped and served by the live API on 2026-12-07.
            "tab\tinside",
            "line\nbreak",
            "control\u{1}inside",
            "bell\u{7}inside",
            "ends with a backslash\\",
            "\"starts with a quote",
        ] {
            assert_eq!(unsendable_text(&txt(sent)), None, "{sent:?}");
        }
        assert_eq!(unsendable_text(&txt(&"x".repeat(255))), None);
        for refused in [
            "",
            " lead",
            "trail ",
            "tab\t",
            "\u{a0}no-break space first",
            r#""quoted""#,
            r#"ends with a quote""#,
            "nul\u{0}inside",
            "del\u{7f}inside",
            "c1\u{85}inside",
            // A control character at either end: U+0001 was seen only inside a text.
            "bell\u{7}",
            "\u{1}lead",
            "\u{1f}",
            "\u{2}both\u{3}",
        ] {
            assert!(unsendable_text(&txt(refused)).is_some(), "{refused:?}");
        }
        assert!(unsendable_text(&txt(&"x".repeat(256))).is_some());
        // 128 two-octet characters are 256 octets.
        assert!(unsendable_text(&txt(&"я".repeat(128))).is_some());
        assert!(unsendable_text(&Txt::new(vec![0xff, 0xfe]).unwrap()).is_some());
    }

    #[test]
    fn each_type_writes_the_observed_fields() {
        use serde_json::json;
        for (rtype, text, expected) in [
            (RecordType::A, "192.0.2.1", json!({"address": "192.0.2.1"})),
            (
                RecordType::AAAA,
                "2001:db8::1",
                json!({"address": "2001:db8::1"}),
            ),
            (
                RecordType::CNAME,
                "target.example.net.",
                json!({"target": "target.example.net."}),
            ),
            (
                RecordType::NS,
                "ns.example.net.",
                json!({"target": "ns.example.net."}),
            ),
            (
                RecordType::MX,
                "10 mail.example.org.",
                json!({"exchange": "mail.example.org.", "preference": 10}),
            ),
            (
                RecordType::SRV,
                "1 5 5060 sip.example.org.",
                json!({"target": "sip.example.org.", "priority": 1, "weight": 5, "port": 5060}),
            ),
            (
                RecordType::CAA,
                "0 issue \"letsencrypt.org\"",
                json!({"flag": 0, "tag": "issue", "value": "letsencrypt.org"}),
            ),
            (
                RecordType::CAA,
                "128 issuewild \"ca.example.net;account=1\"",
                json!({"flag": 128, "tag": "issuewild", "value": "ca.example.net;account=1"}),
            ),
            (
                RecordType::CAA,
                "0 iodef \"mailto:security@example.net\"",
                json!({"flag": 0, "tag": "iodef", "value": "mailto:security@example.net"}),
            ),
            (RecordType::TXT, "\"v1\"", json!({"text": "v1"})),
            // Observed on 2026-12-07 (module documentation, notes 1 and 3).
            (
                RecordType::MX,
                "0 .",
                json!({"exchange": ".", "preference": 0}),
            ),
            (
                RecordType::SRV,
                "0 0 0 .",
                json!({"target": ".", "priority": 0, "weight": 0, "port": 0}),
            ),
            (RecordType::CNAME, ".", json!({"target": "."})),
            (
                RecordType::CAA,
                "0 issue \"ca\\\\zw\\\"probe\"",
                json!({"flag": 0, "tag": "issue", "value": "ca\\zw\"probe"}),
            ),
            (
                RecordType::TXT,
                "\"tab\\009in\"",
                json!({"text": "tab\tin"}),
            ),
            (
                RecordType::TXT,
                "\"two words; in\\\"ner back\\\\slash\"",
                json!({"text": "two words; in\"ner back\\slash"}),
            ),
            (RecordType::TXT, "\"\\209\\142\"", json!({"text": "ю"})),
        ] {
            let fields = encode(rtype, &data(rtype, text)).unwrap();
            assert_eq!(serde_json::to_value(&fields).unwrap(), expected, "{rtype}");
        }
    }

    /// What the client sends, listed back as the API was seen to list it, reads as the value
    /// that was written.
    #[test]
    fn written_values_read_back_from_their_listed_form() {
        use serde_json::json;
        for (rtype, text, listed) in [
            (RecordType::A, "192.0.2.1", json!({"address": "192.0.2.1"})),
            (
                RecordType::CNAME,
                "target.example.net.",
                json!({"target": "target.example.net."}),
            ),
            (
                RecordType::NS,
                "ns.example.net.",
                json!({"target": "ns.example.net."}),
            ),
            (
                RecordType::MX,
                "10 mail.example.org.",
                json!({"exchange": "mail.example.org.", "preference": 10}),
            ),
            (
                RecordType::CAA,
                "128 issuewild \"ca.example.net; account=1\"",
                json!({"flag": 128, "tag": "issuewild", "value": "ca.example.net; account=1"}),
            ),
            (
                RecordType::TXT,
                "\"two words; in\\\"ner back\\\\slash\"",
                json!({"text": "two words; in\\\"ner back\\\\slash"}),
            ),
            (
                RecordType::TXT,
                "\"\\209\\142\"",
                json!({"text": "\\209\\142"}),
            ),
        ] {
            assert_eq!(read(rtype, listed), data(rtype, text), "{rtype} {text}");
        }
    }

    #[test]
    fn values_without_an_established_encoding_are_not_sent() {
        for (rtype, text) in [
            (RecordType::NS, "."),
            // The root as an MX exchange or an SRV target in other forms than the observed null
            // MX (`0 .`) and SRV "no service" (`0 0 0 .`).
            (RecordType::MX, "10 ."),
            (RecordType::SRV, "1 0 5060 ."),
            (RecordType::SRV, "0 0 1 ."),
            (RecordType::SRV, "0 1 0 ."),
            (RecordType::SRV, "1 0 0 ."),
            // A control character at an end of a TXT value: not observed.
            (RecordType::TXT, "\"\\001lead\""),
            (RecordType::TXT, "\"trail\\031\""),
            (RecordType::CNAME, "a\\.b.example.net."),
            (RecordType::TXT, "\" lead\""),
            (RecordType::TXT, "\"trail \""),
            (RecordType::TXT, "\"ends with a quo\\\"\""),
            (RecordType::TXT, "\"\""),
            (RecordType::TXT, "\"\\255\""),
            (RecordType::CAA, "0 issue \"\""),
            (RecordType::CAA, "0 issue \" a\""),
            // The listing drops a last quote; text outside ASCII is stored as an A-label.
            (RecordType::CAA, "0 issue \"ab\\\"\""),
            (RecordType::CAA, "0 issue \"c\\195\\169\""),
            // Refused by the live API on 2026-12-07 (module documentation, note 3): a space
            // inside the value, a tag other than `issue`, `issuewild` and `iodef`.
            (RecordType::CAA, "0 issue \"ca.example.net; account=1\""),
            (RecordType::CAA, "0 issue \"ca.example.net zw\""),
            (RecordType::CAA, "0 tbs \"zw\""),
            (RecordType::TLSA, "3 1 1 0a1b"),
        ] {
            assert!(
                encode(rtype, &data(rtype, text)).is_none(),
                "{rtype} {text}"
            );
        }
        let long = format!("\"{}\" \"x\"", "x".repeat(255));
        assert!(encode(RecordType::TXT, &data(RecordType::TXT, &long)).is_none());
        assert!(encode(RecordType::A, &RecordData::non_canonical("x")).is_none());
    }
}
