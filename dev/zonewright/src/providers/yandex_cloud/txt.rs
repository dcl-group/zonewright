//! TXT value operations: the `WholeSet` shape of the value layer over the strict record set
//! call.
//!
//! The record set is the native unit, addressed by name and type, and it is replaced through
//! `updateRecordSets`, whose deletions must match the record set at the provider exactly. Every
//! write therefore carries the old set as the client read it and the provider refuses the write
//! if the set changed in between: `ValueGuarantee::Conditional` (design sections 3.4 and 3.5).
//! The value layer takes the per-name lock, reads, computes the new member list and calls
//! [`WholeSet::write`] or [`WholeSet::delete`]; this file maps those onto the API:
//!
//! - read: `getRecordSet` with the absolute name and type `TXT`, under the zone-ID
//!   cache. A `404` with a freshly resolved zone ID is "no record set"; with a cached ID the zone
//!   is first confirmed with `DnsZone.get`, since the same status answers a missing zone;
//! - write without a prior set: `additions` only, with the configured or requested TTL;
//! - write over a prior set: `deletions` with the JSON object read, unchanged (design section
//!   11.3), and `additions` with the same name, TTL and description and the new data;
//! - delete: `deletions` only. A record set cannot hold no data (documented `data` range 1 to
//!   100), so the last value is removed by deleting the set.
//!
//! A failed condition is refused with `400` and code 9 (observed, `rrset.rs`); a refusal is
//! interpreted against a new read (`rrset.rs`), and a changed set is `Error::Conflict`, which the
//! value layer answers by running the operation once more. A write sent once and answered with an
//! unknown outcome (a 5xx, a timeout, an operation still running) is `Error::Transient`.
//!
//! TXT dialect (design sections 4.4 and 11.2): read by [`read_txt`], the one rule both levels
//! read TXT data by, so that the record level and these operations agree on what a record
//! holds. A value is written by [`write_txt`]: a plain value unquoted, as the TXT-level version
//! proven against the live API did and as lego does (`Data: []string{value}`,
//! yandexcloud.go:224-238), except one with `;`, `(` or `)`; every other value as the canonical
//! text, quoted 255-octet chunks with the escapes `\"`, `\\` and `\DDD`, which is also what the
//! record level writes. Either form reads back as the same value at both levels.
//!
//! Observed against the live API of Yandex Cloud on 2026-12-06 (plain `updateRecordSets`
//! requests, the listing, and the answers of the zone's two name servers to a TXT question for
//! each name). The API stores and lists a `data` element exactly as sent, quoted or not, except
//! that it splits text longer than 255 octets itself; the name servers serve the master-file
//! reading of the element:
//!
//! | `data` sent                              | listed as                 | served as                                    |
//! | ---------------------------------------- | ------------------------- | -------------------------------------------- |
//! | `hello`                                  | as sent                   | `"hello"`                                    |
//! | `two words`                              | as sent                   | `"two" "words"`                              |
//! | `v=spf1 include:_spf.example.net ~all`  | as sent                   | `"v=spf1" "include:_spf.example.net" "~all"` |
//! | `a;b`                                    | as sent                   | `"a"`                                        |
//! | `v=DKIM1; k=rsa; p=abc`                  | as sent                   | `"v=DKIM1"`                                  |
//! | `(paren)`                                | as sent                   | `"paren"`                                    |
//! | `"two words"`                            | as sent                   | `"two words"`                                |
//! | `"a;b"`                                  | as sent                   | `"a;b"`                                      |
//! | `"a" "b"`                                | as sent                   | `"a" "b"`                                    |
//! | `"in\"ner"`                              | as sent                   | `"in\"ner"`                                  |
//! | `"back\\slash"`                          | as sent                   | `"back\\slash"`                              |
//! | `"caf\195\169"`                          | as sent                   | `"caf\195\169"`                              |
//! | `"` + 300 times `a` + `"`                | `"<255 a>" "<45 a>"`      | two strings, of 255 and 45 octets            |
//! | 300 times `a`, unquoted                  | `<255 a> <45 a>`          | two strings, of 255 and 45 octets            |
//! | `"<255 a>" "<45 a>"`                     | as sent                   | two strings, of 255 and 45 octets            |
//!
//! Text outside ASCII in `data` is refused, quoted or not: `400`, code 3, "Non-ascii characters
//! in record data are not allowed"; the `\DDD` form of the same octets is accepted (the row
//! above). Two equal elements in one `data` are refused: `400`, code 3, "Validation failed: ...
//! additions[0].data: Elements must be unique". So the escapes of the canonical text are what
//! the API takes, the value operations accept a value of any bytes
//! (`Capabilities::txt_plain_only` is false), and a value the client wrote as one long quoted
//! string or as 255-octet chunks reads back as the same value from the split form.
//!
//! A second probe of the same day (plain requests, the listing, the name servers) added the
//! edges: `""` is accepted and served as one empty string; `"a""b"`, two quoted strings with
//! nothing between them, is accepted, listed as sent and served as the two strings `"a" "b"`;
//! unquoted `back\\slash` (an escaped backslash outside quotes) is accepted, listed as sent and
//! served as `back\slash`, so an escape outside quotes is read as in a master file; one element
//! of more than 1024 characters is refused (`400`, code 3, "Validation failed: ... Length must
//! be in the range of 1 to 1024"), which is the client's own bound ([`MAX_ELEMENT`]); and two
//! elements that spell the same value differently (`same` and `"same"`) are refused (`400`,
//! code 3, "RecordSet.data cannot have duplicates"), so the API compares the values, not the
//! texts. The value layer never adds a value the set already holds in any spelling, so the
//! client sends no such pair.
//!
//! The kept probe of 2026-12-09 (plain requests, `getRecordSet`, the listing, both name servers)
//! made that precise: `"ab"` and `"a" "b"` in one `data`, one joined value in two cuts, were
//! taken, listed in that order and served as two records, of one string and of two. So the API
//! compares the strings of the elements (`same` and `"same"` are both the one string `same`),
//! not their joined values. The same probe: `"a" "" "b"` was listed as sent and served as the
//! three strings `a`, ``, `b`; a quoted string of exactly 255 octets was listed as sent and
//! served as one string; one quoted string of 256 octets was taken and stored cut, `"<255>"
//! "<1>"`, and served so, as the long string of 2026-12-06 was.
//!
//! The client's own writes were then run against the live API (`live_yandex_cloud_assumptions`,
//! 2026-12-06): values with a quote, a backslash, text outside ASCII and a semicolon, written
//! by `set_rrset` and by the value operations, were read back as written and served by both
//! name servers as the same values.
//!
//! The standard probe `forms` of 2026-12-07 (plain requests, the listing, both name servers)
//! added the spaces: `" lead and trail "`, `"two  spaces"` and `"  "` are listed as sent and
//! served as one string with every space kept; unquoted ` lead` is served as `"lead"` and
//! unquoted `two  spaces` as `"two" "spaces"`, so unquoted spaces, a leading one included, only
//! separate strings, as in a master file and as [`read_txt`] reads them. `"\"wrapped\""` is
//! served as one string that holds the two quotes. The client's writes (quoted strings) keep
//! every space: `live_yandex_cloud_assumptions` of the same day wrote a value with a space at
//! each end and one with two spaces in a row, and both name servers served them as written.
//!
//! The standard probe `values` of 2026-12-07 (plain requests, the listing, both name servers):
//! a quoted string directly followed or preceded by an unquoted one (`"a"b`, `a"b"`) is
//! accepted, listed as sent and served as two strings (`"a" "b"`), and is read so; an
//! unterminated quote (`"abc`, `a"b`) is refused, `400`, code 3, "Incorrect format: EOF in
//! quoted string"; and one quoted string of 563 octets holding the escapes `\"` and `\DDD` is
//! refused, `400`, code 3, "Incorrect format: text string too long" (a quoted string of 300
//! octets without escapes was split by the API on 2026-12-06). The client never sends a string
//! of more than 255 octets: it writes 255-octet chunks.

use serde_json::{Map, Value};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::record::{CharacterStrings, RrsetTtl, Txt, TxtDialect};
use crate::redact::Detail;
use crate::values::{Member, SetRead, SetState, TxtBase, TxtRecord, TxtSet, WholeSet, WriteTtl};

use super::client::YandexCloud;
use super::records::MAX_ELEMENT;
use super::rrset::{RecordSet, absolute, data_of, ttl_of};

/// Characters the master file format gives a meaning outside double quotes, other than
/// whitespace, `"` and `\`: `;` starts a comment, `(` and `)` group lines.
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record, TXT ("The service uses
// MASTER FILES format.", linked to RFC 1035 section 5; "According to the format specification,
// `;` outside double quotes marks the beginning of a comment"), read 2026-11-15; RFC 1035
// section 5.1 (`(` and `)`). Observed on 2026-12-06 (module documentation): unquoted `a;b` is
// served as `"a"` and unquoted `(paren)` as `"paren"`.
const SPECIAL: [char; 3] = [';', '(', ')'];

/// The value of TXT data, the one rule both levels read TXT by: the record level
/// (`records.rs`) and these operations.
///
/// The record types page says, in its TXT section, that the service uses the master file format
/// and that "The space character serves as a separator. If an input string has spaces, it will
/// be perceived as multiple strings." So the data are read as master-file character-strings
/// separated by whitespace, each quoted (with the escapes of RFC 1035 section 5.1) or unquoted,
/// and the value is their concatenation (design section 4.4): `"ab" "c"`, `ab c`, `"ab" c` and
/// `abc` all hold `abc`.
///
/// Observed against the live API of Yandex Cloud on 2026-12-06 (the table of the module
/// documentation): this is what the zone's name servers serve. Unquoted `two words` is served
/// as the two strings `"two"` and `"words"`, and is read here as those two strings, the value
/// `twowords`, which is also what the inspector reads from the servers' answer (a TXT value is
/// the concatenation of its strings, design section 4.4); it is not read as `two words`. The
/// forms the API stores a long value in, `"<255>" "<45>"` and unquoted `<255> <45>`, read as the
/// one value of 300 octets that was written.
///
/// What a reader gets as a canonical value must be what DNS serves, so everything this rule
/// does not decide with the servers' answers behind it is `None`, read as non-canonical data by
/// the record level and never taken for a value of ours here (an add puts the value next to it,
/// a remove answers `NotPresent`):
///
/// - an unquoted string with `;`, `(` or `)`. The servers were seen to serve `a;b` as `"a"`,
///   `v=DKIM1; k=rsa; p=abc` as `"v=DKIM1"` and `(paren)` as `"paren"`: the text after `;` is a
///   comment and the parentheses are grouping, as in a master file. The client does not rebuild
///   that reading from three samples (a comment that swallows a later quoted string, nested or
///   unbalanced parentheses and a `;` inside them were not asked), and data in which most of
///   what was typed is not served are more useful to a caller shown as they are than as the
///   canonical value of the fragment that survived (the page: to use `;`, "enclose the string
///   containing it in double quotes");
/// - an unterminated quote (observed on 2026-12-07: the API refuses `"abc` and `a"b`, `400`,
///   code 3, "Incorrect format: EOF in quoted string", so it lists none), data that hold no
///   string, and data with a character outside ASCII (the page: "Resource records only support
///   ASCII characters"; observed: the API refuses such data, so it lists none).
///
/// Strings with nothing between them are separate strings: two quoted ones (`"a""b"`, observed
/// on 2026-12-06) and a quoted one next to an unquoted one. Observed against the live API of
/// Yandex Cloud on 2026-12-07 (standard probe `values`, plain requests, the listing and both name
/// servers): `"a"b` and `a"b"` are accepted, listed as sent and served as the two strings `"a"
/// "b"`.
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record, TXT, read 2026-11-15. The
// page's ANAME section shows unquoted TXT examples with spaces and `;` (`v=spf1
// redirect=_spf.example.com`, `v=DKIM1; k=rsa; t=s; p=`) that the TXT section's rule reads as
// several strings and as a comment; the rule of the TXT section is followed, and the
// observation of 2026-12-06 confirms it.
pub(super) fn read_txt(data: &str) -> Option<Txt> {
    let mut value = Vec::new();
    for string in txt_strings(data)? {
        value.extend_from_slice(string.as_bytes());
    }
    Txt::new(value).ok()
}

/// TXT data in the kept reading (`TxtBoundaries::Kept`, design section 2.6): the strings of
/// [`read_txt`], each kept, which is what the name servers serve. `None` where [`read_txt`] is
/// `None`, and for a string of more than 255 octets, which the API was not seen to list (it
/// splits a longer quoted string itself, the module documentation) and whose served form is
/// therefore not known.
// Observed against the live API of Yandex Cloud on 2026-12-06 and 2026-12-07 (the table of the
// module documentation): `"a" "b"` and `"a""b"` are served as the two strings `"a" "b"`,
// unquoted `two words` as `"two" "words"`, `""` as one empty string, and a quoted string of
// 300 octets is listed as `"<255 a>" "<45 a>"` and served as those two strings. Observed
// against the live API of Yandex Cloud on 2026-12-09 (a probe of plain requests: the data
// written, read, listed and asked at both name servers): `"a" "" "b"` was listed as sent and
// served as the strings `a`, ``, `b`.
pub(super) fn read_txt_strings(data: &str) -> Option<CharacterStrings> {
    CharacterStrings::new(
        txt_strings(data)?
            .into_iter()
            .map(|string| string.as_bytes().to_vec()),
    )
    .ok()
}

/// The character-strings of TXT data by the rule of [`read_txt`], each decoded, or `None`
/// where that rule does not decide.
fn txt_strings(data: &str) -> Option<Vec<Txt>> {
    let blank = |c: char| c.is_ascii_whitespace();
    if !data.is_ascii() {
        return None;
    }
    let mut strings = Vec::new();
    let mut rest = data.trim_matches(blank);
    if rest.is_empty() {
        return None;
    }
    while !rest.is_empty() {
        let end = if rest.starts_with('"') {
            closing_quote(rest)? + 1
        } else {
            rest.find(|c: char| blank(c) || c == '"')
                .unwrap_or(rest.len())
        };
        let (token, tail) = rest.split_at(end);
        if !token.starts_with('"') && token.contains(SPECIAL) {
            return None;
        }
        // Whitespace separates strings, and so does a quote: an unquoted string ends at a
        // quote, and a quoted one may be followed at once by another string of either kind
        // (observed: `"a""b"`, `"a"b` and `a"b"` are served as `"a" "b"`).
        strings.push(TxtDialect::Presentation.read(token)?);
        rest = tail.trim_start_matches(blank);
    }
    Some(strings)
}

/// The byte offset of the `"` that closes the quoted string `text` starts with, skipping
/// backslash escapes.
fn closing_quote(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 1;
    while let Some(&byte) = bytes.get(at) {
        match byte {
            b'\\' => at += 2,
            b'"' => return Some(at),
            _ => at += 1,
        }
    }
    None
}

/// The data element for a value being added, or `None` when it does not fit one element.
///
/// A plain value (design section 4.4: 1 to 255 printable ASCII octets without space, `"` and
/// `\`) without a character of [`SPECIAL`] is written as it is, unquoted. Every other value is
/// written as its canonical text: double-quoted strings of at most 255 octets separated by one
/// space, `"` as `\"`, `\` as `\\` and every octet outside printable ASCII as `\DDD`. That
/// covers a value with `;`, `(` or `)`, which unquoted would be a comment or a group
/// ([`read_txt`]), a value with a space, which unquoted would be several strings, and a value
/// with bytes outside ASCII, which the API refuses as they are and takes in the `\DDD` form
/// (observed on 2026-12-06, module documentation). The element is at most [`MAX_ELEMENT`]
/// characters, counted on the text sent.
// Source: https://yandex.cloud/en/docs/dns/concepts/resource-record, TXT ("If you want to use
// the `;` character in a TXT record, enclose the string containing it in double quotes"), read
// 2026-11-15.
pub(super) fn write_txt(value: &Txt) -> Option<String> {
    let text = match TxtDialect::Raw.write(value) {
        Some(text) if value.is_plain() && !text.contains(SPECIAL) => text,
        _ => TxtDialect::Presentation.write(value)?,
    };
    (text.chars().count() <= MAX_ELEMENT).then_some(text)
}

/// The record type as the API spells it.
const TXT: &str = "TXT";

/// Most data elements of one record set.
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets (`data[]`: "The
// number of elements must be in the range 1-100").
pub(super) const MAX_DATA: usize = 100;

impl TxtBase for YandexCloud {
    fn provider(&self) -> ProviderId {
        ProviderId::YandexCloud
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }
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
    ) -> SetRead<String, RecordSet, String> {
        let (zone_id, set) = self.read_set(zone, name, TXT).await?;
        Ok(SetState {
            context: zone_id,
            set: set.map(txt_set).transpose()?,
        })
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        zone_id: &String,
        prior: Option<&RecordSet>,
        members: &[Member<'_, String>],
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let data = data(members)?;
        let (deletions, addition) = match prior {
            None => (Vec::new(), self.new_set(zone, name, data, ttl)?),
            Some(prior) => (vec![prior.0.clone()], replaced(prior, data)),
        };
        let written = self
            .api
            .update_record_sets(zone_id, &deletions, &[addition])
            .await?;
        self.settle(zone, name, TXT, zone_id, prior, written, false)
            .await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        zone_id: &String,
        prior: &RecordSet,
    ) -> Result<(), Error> {
        let written = self
            .api
            .update_record_sets(zone_id, std::slice::from_ref(&prior.0), &[])
            .await?;
        self.settle(zone, name, TXT, zone_id, Some(prior), written, true)
            .await
    }
}

impl YandexCloud {
    /// A new record set: the absolute name, the caller's or the configured TTL.
    /// The API carries the TTL as a string (an int64 in proto3 JSON).
    fn new_set(
        &self,
        zone: &DomainName,
        name: &DomainName,
        data: Vec<Value>,
        ttl: WriteTtl,
    ) -> Result<Value, Error> {
        let ttl = match ttl {
            WriteTtl::New(Some(RrsetTtl::Explicit(ttl)))
            | WriteTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
            WriteTtl::New(None | Some(RrsetTtl::ProviderDefault))
            | WriteTtl::Existing(None | Some(RrsetTtl::ProviderDefault)) => self.ttl,
        };
        let mut set = Map::new();
        set.insert(
            "name".into(),
            Value::String(absolute(zone, name)?.to_owned()),
        );
        set.insert("type".into(), Value::String(TXT.to_owned()));
        set.insert("ttl".into(), Value::String(ttl.to_string()));
        set.insert("data".into(), Value::Array(data));
        Ok(Value::Object(set))
    }
}

/// The value layer's view of a record set. A set without its `data` list or with a data element
/// that is not a string is an answer the client cannot interpret.
fn txt_set(set: Value) -> Result<TxtSet<String, RecordSet>, Error> {
    let ttl = ttl_of(&set).and_then(|secs| RrsetTtl::from_secs(secs).ok());
    let records = data_of(&set)?
        .into_iter()
        .map(|text| TxtRecord {
            value: read_txt(text),
            ttl,
            handle: text.to_owned(),
        })
        .collect();
    Ok(TxtSet {
        records,
        ttl,
        snapshot: RecordSet(set),
    })
}

/// The data to write: the elements kept, unchanged, then the value added.
fn data(members: &[Member<'_, String>]) -> Result<Vec<Value>, Error> {
    let mut data = Vec::with_capacity(members.len());
    for member in members {
        let text = match member {
            Member::Kept(record) => record.handle.clone(),
            Member::Added(value) => write_txt(value).ok_or(Error::InvalidInput {
                detail: Detail::constant(
                    "the TXT value does not fit one data element of 1024 characters",
                ),
                code: None,
                maybe_applied: false,
            })?,
        };
        data.push(Value::String(text));
    }
    if data.len() > MAX_DATA {
        return Err(Error::InvalidInput {
            detail: Detail::constant("a Yandex Cloud record set holds at most 100 values"),
            code: None,
            maybe_applied: false,
        });
    }
    Ok(data)
}

/// The record set that replaces `prior`: its name, type, TTL and description as read, with
/// `data`. An existing record set keeps its TTL (design section 3.6).
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets (`RecordSet`:
// `name`, `type`, `ttl`, `data[]`, `description`).
fn replaced(prior: &RecordSet, data: Vec<Value>) -> Value {
    let mut set = Map::new();
    for key in ["name", "type", "ttl", "description"] {
        if let Some(value) = prior.0.get(key) {
            set.insert(key.to_owned(), value.clone());
        }
    }
    set.insert("data".into(), Value::Array(data));
    Value::Object(set)
}
