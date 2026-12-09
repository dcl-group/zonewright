//! The mapping between a record's `content` and `RecordData`, in both directions.
//!
//! `content` is a JSON array: "The exact length of the array depends on the type of rrset, each
//! individual record parameter must be a separate element of the array", with the examples
//! `SRV-record: [100, 1, 5061, "example.com"]` and `CNAME-record: ["the.target.domain"]` (the
//! Gcore spec and the EdgeCenter spec, `InputResourceRecord.content`). The form per type:
//!
//! | Type          | `content`                         | Source                                          |
//! | ------------- | --------------------------------- | ----------------------------------------------- |
//! | A, AAAA       | `["192.0.2.1"]`                   | the specs' examples; dns-update; the SDK        |
//! | CNAME, NS     | `["target.example.org"]`          | the specs' CNAME example; dns-update; the SDK   |
//! | MX            | `[10, "mail.example.org"]`        | dns-update (`record_to_content`); the SDK       |
//! | SRV           | `[10, 20, 5060, "sip.example.org"]` | the specs' example; dns-update; the SDK       |
//! | CAA           | `[0, "issue", "ca.example.net"]`  | dns-update; the SDK                             |
//! | TXT           | `["v=spf1 mx -all"]`              | Gcore's record guide (below); lego's fixture `create_rrset-request.json`; dns-update; the SDK |
//!
//! TXT: the string is the value itself, spaces inside included. Source for Gcore: the table of
//! `content` formats in
//! <https://docs.gcore.com/dns/dns-records/manage-dns-records-non-advanced-interface-mode>
//! ("TXT | `["text"]` | `["v=spf1 mx -all"]`"). For EdgeCenter no source shows a space: assumed
//! the same, by the common ancestry of the two APIs (the provider's certbot plugin expects
//! `"coexisting content"` in its own mock, which is the plugin's assumption, not an observation).
//! CAA: the value is one unquoted string as dns-update and the SDK write it; Gcore's control panel
//! asks for the value "enclosed in double quotes", which is a matter of the form, not of the
//! API's `content`.
//!
//! Sources: the specs (see `api.rs`); dns-update
//! <https://github.com/stalwartlabs/dns-update/blob/main/src/providers/gcore.rs>
//! (`record_to_content`, `parse_content`); the SDK `client_dto.go` (`ToContent`,
//! `ContentToString`). The specs' own MX example (`["mail1.example.com", "mail2.example.com"]`)
//! lists two hosts in one array, as their A and AAAA examples list two addresses, against the
//! rule "each individual record parameter must be a separate element"; the client follows the
//! rule and the two client codes, which agree.
//!
//! Names inside `content` are written as the specs' examples write them: fully qualified, without
//! the trailing dot (`the.target.domain`, `example.com`). They are read as absolute with or
//! without a trailing dot: the API spells every name that way (owner names, zone names), and
//! dns-update strips a trailing dot when it reads one.
//!
//! # The TXT string at Gcore ([`TxtForm::Escaped`])
//!
//! Observed against the live API of Gcore on 2026-12-07 (plain requests: `POST
//! /v2/zones/{zone}/{name}/TXT` with `{"ttl":120,"resource_records":[{"content":[<one
//! string>]}]}`, then the `content` a `GET` of the rrset listed and what the zone's name server
//! served):
//!
//! - `plain`, `two words`, `semi;colon k=v`, `two  spaces`, ` lead and trail ` (the spaces at
//!   the ends kept) and `a"b` (a bare double quote) were listed as sent and served as that one
//!   string;
//! - a backslash is an escape character: `a\b` was listed as sent and served as `ab`, `a\\b` as
//!   `a\b`, `a\"b` as `a"b`, `x\;y` as `x;y`, `\065BC` as `ABC`, `caf\195\169` as the octets of
//!   `café`, `tab\009end` with a tab octet; the listing states the content exactly as sent, the
//!   escapes not normalized;
//! - raw UTF-8 (`café`) was listed as sent and served as its octets;
//! - a content that begins and ends with a double quote loses that pair when it is written:
//!   `"quoted words"` was listed as `quoted words` and served so, `"part one" "part two"` was
//!   listed as `part one" "part two` and served as that one string, a lone `"` was listed and
//!   served as the empty string; written as `\"quoted words\"` it was listed as sent and served
//!   as `"quoted words"`, with its quotes;
//! - 300 octets were listed whole and served as strings of at most 255 octets;
//! - two strings in one `content` array were refused with `400`: one string per record.
//!
//! Observed against the live API of Gcore on 2026-12-07, later that day (the probe of plain
//! requests `txt2`, the same three steps):
//!
//! - the empty string was listed and served as the empty string;
//! - `a\000b`, `a\001b`, `a\031b` and `a\127b` were listed as sent and served with that octet
//!   (NUL included); a raw tab was listed as sent and served as the tab octet;
//! - a string that begins with a bare `"` and does not end with one (`"abc`), or ends with one
//!   and does not begin with one (`abc"`), was listed as sent and served with the quote;
//! - a `\` at the end (`a\`) was served without it (`a`); a `\` before a character outside ASCII
//!   (`a\é`) was served as that character; a `\` before one or two digits that are not followed
//!   by a third (`a\12`) was served as the digits (`a12`); `a\1234` as `a{4` (`\123`, then `4`);
//! - 1000 octets were listed whole and served in strings of at most 255; 4096 were refused with
//!   `400` ("TXT-record value must not contain more than 4,000 characters").
//!
//! So a value is written as one string with every `\` written `\\`, every `"` written `\"`
//! (which also keeps a value that begins and ends with a quote from losing them), every control
//! octet as `\DDD` (NUL included), and every other character as it is (printable ASCII and UTF-8
//! raw); the empty value as the empty string. Not written: a value that is not UTF-8 (it cannot
//! be a JSON string) and a string of more than 4000 characters (the API refuses it). A listed
//! string is read by the same rules: `\DDD` (at most 255) is that octet, `\` before one or two
//! digits not followed by a third is those digits, `\` before any other character is that
//! character, a `\` at the end is nothing, a raw tab is the tab octet, anything else as it is. A
//! listed string the observations do not settle is non-canonical data (design section 4.9), never
//! a value: one that begins and ends with a bare `"` (the API removes such a pair when it is
//! written, so a listed one is not seen), one with a raw control character other than a tab, and
//! one with a `\` followed by three digits above 255 or by a control character.
//!
//! # CAA values at Gcore
//!
//! Observed against the live API of Gcore on 2026-12-07 (the probe `caa`): the value string of
//! CAA content is read by the same rules as a TXT string: `ca.example.net; account="x"` (bare
//! quotes inside) and `ca.example.net; account=a b` were listed as sent and served as sent; `café`
//! was served as its octets; `ca\example.net` was served as `caexample.net`. So at Gcore a CAA
//! value is written as it is when it is UTF-8 without a `\`, without a control octet and not
//! beginning and ending with `"`, a lone `"` included (none of these was written; a TXT string of
//! a lone `"` was stored as the empty string), and a listed value is read by the TXT rules. A
//! name with an escaped octet (`we\.ird.example.net`, `we\046ird.example.net`) was refused with
//! `400` as a CNAME target: names with an escaped octet are not sent.
//!
//! # PTR, HTTPS, SVCB and DS at Gcore
//!
//! Observed against the live API of Gcore on 2026-12-07 (the probe `types`), each created,
//! listed and served: PTR `["host.example.org"]` (served `host.example.org.`); HTTPS
//! `[1, ".", ["alpn", "h2"]]` (served `1 . alpn="h2"`); SVCB `[1, "svc.example.net",
//! ["alpn", "h2"]]` and `[0, "svc.example.net"]`, listed with the target's trailing dot
//! (`svc.example.net.`); DS `[12345, 13, 2, "<hex digest>"]` (served with the digest in upper
//! case). Refused with `400`: any of these as one string; a parameter as `"alpn=h2"` instead of an
//! array; `["port", "8443"]` ("must be valid uint16 port, got: string"); DS as one string ("should
//! contain exactly 4 elements"). So the client writes PTR as a name, DS as four elements, and
//! HTTPS and SVCB as the priority, the target (`.` as itself) and an `alpn` parameter as an array
//! of the key and its identifiers; an HTTPS or SVCB value with any other parameter is not sent
//! (none was seen accepted). A listed parameter array of strings or numbers is read as
//! `key=value,…`.
//!
//! # The TXT string at EdgeCenter ([`TxtForm::Plain`])
//!
//! None of the Gcore observations above is assumed to hold at EdgeCenter, whose API was not
//! observed: the string is the value's bytes, and only the values below are written.
//!
//! # What is not sent
//!
//! What no source establishes is not sent ([`write`] gives `None`, the record layer answers
//! `Error::InvalidInput`), unless the rrset already holds the value, which is then written back
//! exactly as the API returned it:
//!
//! - escapes: at EdgeCenter no source says how the API treats `"` or `\` inside a CAA string, so
//!   a CAA value with either, or with a byte outside printable ASCII, is not sent, nor such a TXT
//!   value, nor TXT text with leading or trailing spaces (it could be trimmed); at Gcore the TXT
//!   and CAA values listed above; at both, a name with an escaped octet (Gcore refuses it);
//! - at EdgeCenter, PTR, HTTPS, SVCB and DS: not among its types;
//! - at EdgeCenter, TXT values over 255 octets: whether the API splits or refuses a longer string
//!   is not documented, and a record with several strings has no documented form;
//! - the root name as a target.
//!
//! Content the client cannot read in this way (an element of another JSON type, a string with
//! whitespace, a quote or a backslash where the type has no text field, the wrong number of
//! elements) is kept as non-canonical data (design section 4.9), its text being the JSON array.

use std::fmt::Write as _;

use serde_json::Value;

use super::TxtForm;
use crate::name::TargetName;
use crate::record::{Caa, Ds, Mx, RecordData, RecordType, Srv, SvcParam, Svcb, Txt};

/// Most octets of a TXT string the client writes: one character-string (RFC 1035 section 3.3).
const MAX_STRING: usize = 255;

/// The text a number or a string element stands for in presentation format; `None` for an
/// element of another kind or a string that would not survive being joined with spaces.
fn element(value: &Value) -> Option<String> {
    match value {
        Value::Number(number) => number.as_u64().map(|n| n.to_string()),
        Value::String(text)
            if !text.is_empty()
                && !text
                    .chars()
                    .any(|c| c.is_whitespace() || c == '"' || c == '\\') =>
        {
            Some(text.clone())
        }
        _ => None,
    }
}

/// A non-negative number, as a JSON number or as a string of digits.
fn number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
            text.parse().ok()
        }
        _ => None,
    }
}

/// `content` as non-canonical data: the JSON array as text.
pub(super) fn opaque(content: &[Value]) -> RecordData {
    RecordData::non_canonical(&serde_json::to_string(content).unwrap_or_default())
}

/// The value of TXT content: one string, read by the rules of `form` (module documentation).
/// `None` for any other form (no source gives one; Gcore refuses two strings, observed on
/// 2026-12-07) and for a string those rules do not settle.
// Source: lego's fixture `create_rrset-request.json` (`"content": ["ADw2sEd8…"]`) and its reading
// of `content[0]`; dns-update `DnsRecord::TXT(content) => [String(content)]`; the EdgeCenter
// certbot plugin `record_content()` reads `content[0]`.
pub(super) fn read_txt(form: TxtForm, content: &[Value]) -> Option<Txt> {
    match content {
        [Value::String(text)] => match form {
            TxtForm::Plain => Txt::new(text.as_bytes()).ok(),
            TxtForm::Escaped => unescape(text).and_then(|bytes| Txt::new(bytes).ok()),
        },
        _ => None,
    }
}

/// The octets a listed Gcore string is served as, or `None` where the observations do not settle
/// it (module documentation).
fn unescape(text: &str) -> Option<Vec<u8>> {
    if text == "\"" || (text.len() > 1 && text.starts_with('"') && text.ends_with('"')) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                // A `\` at the end is nothing.
                None => {}
                Some(first) if first.is_ascii_digit() => {
                    let mut digits = vec![first];
                    while digits.len() < 3 {
                        match chars.next_if(char::is_ascii_digit) {
                            Some(digit) => digits.push(digit),
                            None => break,
                        }
                    }
                    if digits.len() == 3 {
                        let octet: u32 = digits
                            .iter()
                            .try_fold(0, |n, d| d.to_digit(10).map(|d| n * 10 + d))?;
                        out.push(u8::try_from(octet).ok()?);
                    } else {
                        // One or two digits: the digits themselves.
                        out.extend(digits.iter().filter_map(|d| u8::try_from(*d).ok()));
                    }
                }
                Some(next) if next.is_control() => return None,
                Some(next) => push_char(&mut out, next),
            },
            '\t' => out.push(b'\t'),
            c if c.is_ascii_control() => return None,
            c => push_char(&mut out, c),
        }
    }
    Some(out)
}

/// Appends the UTF-8 octets of `c`.
fn push_char(out: &mut Vec<u8>, c: char) {
    let mut buffer = [0; 4];
    out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
}

/// Most characters of a TXT string Gcore takes. Observed against the live API of Gcore on
/// 2026-12-07 (the probe `txt2`): 1000 octets were stored, 4096 refused with `400` ("TXT-record
/// value must not contain more than 4,000 characters").
const GCORE_MAX_TXT: usize = 4000;

/// A value as Gcore's string (module documentation): `\` and `"` escaped, control octets as
/// `\DDD`, everything else as it is. `None` for data that is not UTF-8 and for a string of more
/// than [`GCORE_MAX_TXT`] characters.
fn escape(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?;
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        match c {
            '\\' | '"' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\{:03}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    (out.chars().count() <= GCORE_MAX_TXT).then_some(out)
}

/// The string of a new TXT record holding `value`, or `None` when the client does not write it
/// (module documentation).
pub(super) fn write_txt(form: TxtForm, value: &Txt) -> Option<String> {
    match form {
        TxtForm::Plain => plain(value.as_bytes(), MAX_STRING),
        TxtForm::Escaped => escape(value.as_bytes()),
    }
}

/// A record's value as `RecordData`: canonical where the content has the form of its type,
/// non-canonical otherwise.
pub(super) fn read(form: TxtForm, rtype: RecordType, content: &[Value]) -> RecordData {
    let canonical = match rtype {
        RecordType::TXT => read_txt(form, content).and_then(|value| value.to_data().ok()),
        RecordType::CAA => match content {
            [flags, Value::String(tag), Value::String(value)] => number(flags)
                .and_then(|flags| u8::try_from(flags).ok())
                .and_then(|flags| {
                    let value = match form {
                        TxtForm::Plain => Some(value.as_bytes().to_vec()),
                        TxtForm::Escaped => unescape(value),
                    }?;
                    Caa {
                        flags,
                        tag: tag.clone(),
                        value,
                    }
                    .to_data()
                    .ok()
                }),
            _ => None,
        },
        RecordType::HTTPS | RecordType::SVCB => read_svcb(rtype, content),
        RecordType::DS => read_ds(content),
        _ => content
            .iter()
            .map(element)
            .collect::<Option<Vec<String>>>()
            .filter(|parts| !parts.is_empty())
            .and_then(|parts| RecordData::parse_provider(rtype, &parts.join(" "), None).ok()),
    };
    canonical.unwrap_or_else(|| opaque(content))
}

/// HTTPS or SVCB content (module documentation): a priority, a target and parameter arrays of
/// strings or numbers, read as presentation text.
fn read_svcb(rtype: RecordType, content: &[Value]) -> Option<RecordData> {
    let [priority, Value::String(target), params @ ..] = content else {
        return None;
    };
    let target = match target.as_str() {
        "." => ".".to_owned(),
        name if name.ends_with('.') => name.to_owned(),
        name => format!("{name}."),
    };
    let mut text = format!("{} {target}", number(priority)?);
    for param in params {
        let Value::Array(items) = param else {
            return None;
        };
        let [key, values @ ..] = items.as_slice() else {
            return None;
        };
        let key = element(key)?;
        let values = values
            .iter()
            .map(element)
            .collect::<Option<Vec<String>>>()?;
        text.push(' ');
        text.push_str(&key);
        if !values.is_empty() {
            text.push('=');
            text.push_str(&values.join(","));
        }
    }
    RecordData::parse_provider(rtype, &text, None).ok()
}

/// Text the client writes as a string of its own: printable ASCII without `"` and `\`, without
/// leading or trailing spaces, 1 to `max` octets.
fn plain(bytes: &[u8], max: usize) -> Option<String> {
    let usable = (1..=max).contains(&bytes.len())
        && bytes
            .iter()
            .all(|&b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\')
        && bytes.first() != Some(&b' ')
        && bytes.last() != Some(&b' ');
    if usable {
        String::from_utf8(bytes.to_vec()).ok()
    } else {
        None
    }
}

/// A name as `content` carries it: absolute, without the trailing dot. `None` for the root and
/// for a name with an escaped octet.
fn name(target: &TargetName) -> Option<Value> {
    let text = target.to_string();
    if text.contains('\\') {
        return None;
    }
    text.strip_suffix('.')
        .filter(|name| !name.is_empty())
        .map(|name| Value::String(name.to_owned()))
}

/// A CAA value as Gcore's string (module documentation): UTF-8 without `\` or a control octet,
/// not beginning and ending with `"`; a lone `"` both begins and ends with one (a TXT string of
/// a lone `"` was observed stored as the empty string).
fn caa_value(value: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(value).ok()?;
    let usable = !text.is_empty()
        && !text.chars().any(|c| c == '\\' || c.is_control())
        && !(text.starts_with('"') && text.ends_with('"'));
    usable.then(|| text.to_owned())
}

/// DS content (module documentation): the key tag, the algorithm, the digest type and the digest
/// in hexadecimal, as the core's DS data (RFC 4034 section 5).
fn read_ds(content: &[Value]) -> Option<RecordData> {
    let [tag, algorithm, digest_type, Value::String(digest)] = content else {
        return None;
    };
    if digest.is_empty() || digest.len() % 2 != 0 || !digest.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let digest = digest
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect::<Option<Vec<u8>>>()?;
    Ds {
        key_tag: u16::try_from(number(tag)?).ok()?,
        algorithm: u8::try_from(number(algorithm)?).ok()?,
        digest_type: u8::try_from(number(digest_type)?).ok()?,
        digest,
    }
    .to_data()
    .ok()
}

/// DS data as content: four elements, the digest in lower-case hexadecimal.
fn write_ds(data: &RecordData) -> Option<Vec<Value>> {
    let ds = Ds::from_data(data).ok()?;
    let mut hex = String::with_capacity(ds.digest.len() * 2);
    for byte in &ds.digest {
        let _ = write!(hex, "{byte:02x}");
    }
    Some(vec![
        Value::from(ds.key_tag),
        Value::from(ds.algorithm),
        Value::from(ds.digest_type),
        Value::String(hex),
    ])
}

/// HTTPS or SVCB content (module documentation): the priority, the target (`.` as itself, any
/// other name without the trailing dot) and an `alpn` parameter as an array; `None` for any other
/// parameter, or an identifier other than letters, digits, `-`, `/` and `.`.
fn write_svcb(data: &RecordData) -> Option<Vec<Value>> {
    let svcb = Svcb::from_data(data).ok()?;
    let target = if svcb.target.is_root() {
        Value::String(".".to_owned())
    } else {
        name(&svcb.target)?
    };
    let mut content = vec![Value::from(svcb.priority), target];
    for param in &svcb.params {
        let SvcParam::Alpn(ids) = param else {
            return None;
        };
        let plain = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'/' | b'.');
        let mut array = vec![Value::String("alpn".to_owned())];
        for id in ids {
            (!id.is_empty() && id.iter().all(plain)).then_some(())?;
            array.push(Value::String(String::from_utf8(id.clone()).ok()?));
        }
        content.push(Value::Array(array));
    }
    Some(content)
}

/// The `content` of a new record holding `data`, or `None` when the client cannot send it (see
/// the module documentation).
pub(super) fn write(form: TxtForm, rtype: RecordType, data: &RecordData) -> Option<Vec<Value>> {
    if !data.is_canonical() {
        return None;
    }
    match rtype {
        RecordType::A | RecordType::AAAA => Some(vec![Value::String(data.as_str().to_owned())]),
        RecordType::CNAME | RecordType::NS | RecordType::PTR => {
            let target = TargetName::parse(data.as_str()).ok()?;
            Some(vec![name(&target)?])
        }
        RecordType::MX => {
            let mx = Mx::from_data(data).ok()?;
            Some(vec![Value::from(mx.preference), name(&mx.exchange)?])
        }
        RecordType::SRV => {
            let srv = Srv::from_data(data).ok()?;
            Some(vec![
                Value::from(srv.priority),
                Value::from(srv.weight),
                Value::from(srv.port),
                name(&srv.target)?,
            ])
        }
        RecordType::CAA => {
            let caa = Caa::from_data(data).ok()?;
            let value = match form {
                TxtForm::Plain => plain(&caa.value, usize::MAX)?,
                TxtForm::Escaped => caa_value(&caa.value)?,
            };
            Some(vec![
                Value::from(caa.flags),
                Value::String(caa.tag),
                Value::String(value),
            ])
        }
        RecordType::TXT => {
            let txt = Txt::from_data(data).ok()?;
            Some(vec![Value::String(write_txt(form, &txt)?)])
        }
        RecordType::HTTPS | RecordType::SVCB => write_svcb(data),
        RecordType::DS => write_ds(data),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{TxtForm, read, read_txt, write, write_txt};
    use crate::record::{Ds, RecordData, RecordType, Txt};

    fn content(value: Value) -> Vec<Value> {
        match value {
            Value::Array(items) => items,
            other => panic!("not an array: {other}"),
        }
    }

    #[test]
    fn content_round_trips_per_type() {
        for (rtype, text, wire) in [
            (RecordType::A, "192.0.2.1", json!(["192.0.2.1"])),
            (RecordType::AAAA, "2001:db8::1", json!(["2001:db8::1"])),
            (
                RecordType::CNAME,
                "target.example.org.",
                json!(["target.example.org"]),
            ),
            (
                RecordType::NS,
                "ns1.example.net.",
                json!(["ns1.example.net"]),
            ),
            (
                RecordType::MX,
                "10 mail.example.org.",
                json!([10, "mail.example.org"]),
            ),
            (
                RecordType::SRV,
                "10 20 5060 sip.example.org.",
                json!([10, 20, 5060, "sip.example.org"]),
            ),
            (
                RecordType::CAA,
                "0 issue \"ca.example.net\"",
                json!([0, "issue", "ca.example.net"]),
            ),
            (RecordType::TXT, "\"v=spf1 -all\"", json!(["v=spf1 -all"])),
        ] {
            let data = RecordData::parse(rtype, text).unwrap();
            for form in [TxtForm::Plain, TxtForm::Escaped] {
                let sent = write(form, rtype, &data).unwrap();
                assert_eq!(Value::Array(sent.clone()), wire, "{rtype} {text}");
                assert_eq!(read(form, rtype, &sent), data, "{rtype} {text}");
            }
        }
    }

    #[test]
    fn names_with_a_trailing_dot_and_numbers_as_strings_are_read() {
        let mx = RecordData::parse(RecordType::MX, "10 mail.example.org.").unwrap();
        assert_eq!(
            read(
                TxtForm::Plain,
                RecordType::MX,
                &content(json!([10, "mail.example.org."]))
            ),
            mx
        );
        assert_eq!(
            read(
                TxtForm::Plain,
                RecordType::MX,
                &content(json!(["10", "mail.example.org"]))
            ),
            mx
        );
    }

    /// A CAA tag matches without regard to case (RFC 8659 section 4.1): a tag the API returns
    /// with upper-case letters is the same canonical value as the tag in lower case.
    #[test]
    fn a_caa_tag_in_upper_case_is_read() {
        let caa = RecordData::parse(RecordType::CAA, "0 issue \"ca.example.net\"").unwrap();
        assert_eq!(
            read(
                TxtForm::Plain,
                RecordType::CAA,
                &content(json!([0, "Issue", "ca.example.net"]))
            ),
            caa
        );
    }

    #[test]
    fn other_forms_are_non_canonical() {
        for (rtype, wire) in [
            (RecordType::MX, json!(["mail.example.org"])),
            (RecordType::MX, json!([10, "mail.example.org", 3])),
            (RecordType::A, json!(["192.0.2.1", "192.0.2.2"])),
            (RecordType::A, json!([["192.0.2.1"]])),
            (RecordType::A, json!([])),
            (RecordType::CNAME, json!(["a b"])),
            (RecordType::TXT, json!(["a", "b"])),
            (RecordType::TXT, json!([1])),
            (RecordType::CAA, json!([256, "issue", "ca"])),
            (RecordType::SRV, json!([-1, 0, 0, "sip.example.org"])),
        ] {
            for form in [TxtForm::Plain, TxtForm::Escaped] {
                let data = read(form, rtype, &content(wire.clone()));
                assert!(!data.is_canonical(), "{rtype} {wire}");
                assert_eq!(data.as_str(), wire.to_string(), "{rtype} {wire}");
            }
        }
    }

    #[test]
    fn what_no_source_establishes_is_not_sent_in_either_form() {
        for (rtype, text) in [
            (RecordType::TXT, "\"\\255\""),
            (RecordType::CAA, "0 issue \"a\\\\b\""),
            // A lone `"`: as TXT, stored as the empty string (module documentation).
            (RecordType::CAA, "0 issue \"\\\"\""),
            (RecordType::MX, "0 ."),
            (RecordType::CNAME, "we\\.ird.example.org."),
            (RecordType::HTTPS, "1 . port=443"),
            (RecordType::DNAME, "other.example.net."),
        ] {
            let data = RecordData::parse(rtype, text).unwrap();
            for form in [TxtForm::Plain, TxtForm::Escaped] {
                assert_eq!(write(form, rtype, &data), None, "{form:?} {rtype} {text}");
            }
        }
    }

    /// Each value of the observations of 2026-12-07 (module documentation) is written so that
    /// Gcore serves it, and the listed string reads back as the value.
    #[test]
    fn gcore_strings_escape_as_observed() {
        let long = "x".repeat(300);
        for (value, string) in [
            ("plain", "plain"),
            ("two words", "two words"),
            ("semi;colon k=v", "semi;colon k=v"),
            ("two  spaces", "two  spaces"),
            (" lead and trail ", " lead and trail "),
            ("a\"b", "a\\\"b"),
            ("a\\b", "a\\\\b"),
            ("caf\u{e9}", "caf\u{e9}"),
            ("tab\tend", "tab\\009end"),
            ("\"quoted words\"", "\\\"quoted words\\\""),
            (
                "\"part one\" \"part two\"",
                "\\\"part one\\\" \\\"part two\\\"",
            ),
            ("\"", "\\\""),
            (long.as_str(), long.as_str()),
        ] {
            let txt = Txt::new(value.as_bytes()).unwrap();
            let written = write_txt(TxtForm::Escaped, &txt).unwrap();
            assert_eq!(written, string, "{value:?}");
            let content = vec![Value::String(written)];
            assert_eq!(read_txt(TxtForm::Escaped, &content), Some(txt.clone()));
            let data = txt.to_data().unwrap();
            assert_eq!(
                write(TxtForm::Escaped, RecordType::TXT, &data),
                Some(content.clone())
            );
            assert_eq!(read(TxtForm::Escaped, RecordType::TXT, &content), data);
        }
    }

    /// A string another writer stored reads as what Gcore's name servers serve, as observed on
    /// 2026-12-07; a string the observations do not settle is not a value.
    #[test]
    fn gcore_strings_read_as_served() {
        for (listed, served) in [
            ("a\\b", &b"ab"[..]),
            ("a\\\\b", b"a\\b"),
            ("a\\\"b", b"a\"b"),
            ("x\\;y", b"x;y"),
            ("\\065BC", b"ABC"),
            ("caf\\195\\169", "caf\u{e9}".as_bytes()),
            ("tab\\009end", b"tab\tend"),
            ("a\"b", b"a\"b"),
            ("part one\" \"part two", b"part one\" \"part two"),
            ("", b""),
            // The probe `txt2` of 2026-12-07.
            ("a\\000b", b"a\0b"),
            ("a\\127b", b"a\x7fb"),
            ("a\tb", b"a\tb"),
            ("\"abc", b"\"abc"),
            ("abc\"", b"abc\""),
            ("a\\", b"a"),
            ("a\\\u{e9}", "a\u{e9}".as_bytes()),
            ("a\\12", b"a12"),
            ("a\\1234", b"a{4"),
        ] {
            let content = vec![Value::String(listed.to_owned())];
            assert_eq!(
                read_txt(TxtForm::Escaped, &content),
                Some(Txt::new(served).unwrap()),
                "{listed:?}"
            );
        }
        for listed in [
            "\"quoted words\"",
            "\"",
            "\\256",
            "raw\u{1}control",
            "x\\\u{1}",
        ] {
            let content = vec![Value::String(listed.to_owned())];
            assert_eq!(read_txt(TxtForm::Escaped, &content), None, "{listed:?}");
            assert!(!read(TxtForm::Escaped, RecordType::TXT, &content).is_canonical());
        }
        // EdgeCenter's form reads the string as it is.
        let content = vec![Value::String("a\\b".to_owned())];
        assert_eq!(
            read_txt(TxtForm::Plain, &content),
            Some(Txt::new(&b"a\\b"[..]).unwrap())
        );
    }

    /// The forms of the probes `txt2`, `caa` and `types` of 2026-12-07 at Gcore, each written as
    /// observed and read back; the same values are not sent at EdgeCenter.
    #[test]
    fn gcore_forms_of_2026_12_07() {
        let long = format!("\"{}\"", "x".repeat(1000));
        for (rtype, text, wire) in [
            (RecordType::TXT, "\"\"", json!([""])),
            (RecordType::TXT, "\"a\\000b\"", json!(["a\\000b"])),
            (
                RecordType::TXT,
                "\"a\\001b\\031\\127\"",
                json!(["a\\001b\\031\\127"]),
            ),
            (
                RecordType::CAA,
                "0 issue \"ca.example.net; account=\\\"x\\\"\"",
                json!([0, "issue", "ca.example.net; account=\"x\""]),
            ),
            (
                RecordType::CAA,
                "0 issue \"caf\\195\\169.example\"",
                json!([0, "issue", "caf\u{e9}.example"]),
            ),
            (
                RecordType::CAA,
                "0 issue \"ca.example.net; account=a b\"",
                json!([0, "issue", "ca.example.net; account=a b"]),
            ),
            (
                RecordType::PTR,
                "host.example.org.",
                json!(["host.example.org"]),
            ),
            (
                RecordType::HTTPS,
                "1 . alpn=h2",
                json!([1, ".", ["alpn", "h2"]]),
            ),
            (
                RecordType::SVCB,
                "1 svc.example.net. alpn=h2,h3",
                json!([1, "svc.example.net", ["alpn", "h2", "h3"]]),
            ),
            (
                RecordType::SVCB,
                "0 svc.example.net.",
                json!([0, "svc.example.net"]),
            ),
        ] {
            let data = RecordData::parse(rtype, text).unwrap();
            let sent = write(TxtForm::Escaped, rtype, &data).unwrap();
            assert_eq!(Value::Array(sent.clone()), wire, "{rtype} {text}");
            assert_eq!(read(TxtForm::Escaped, rtype, &sent), data, "{rtype} {text}");
        }
        // EdgeCenter keeps to plain strings: none of the Gcore observations is assumed there.
        for (rtype, text) in [
            (RecordType::TXT, "\"a\\000b\""),
            (
                RecordType::CAA,
                "0 issue \"ca.example.net; account=\\\"x\\\"\"",
            ),
            (RecordType::CAA, "0 issue \"caf\\195\\169.example\""),
        ] {
            let data = RecordData::parse(rtype, text).unwrap();
            assert_eq!(write(TxtForm::Plain, rtype, &data), None, "{rtype} {text}");
        }
        let data = RecordData::parse(RecordType::TXT, &long).unwrap();
        assert!(write(TxtForm::Escaped, RecordType::TXT, &data).is_some());
        let over = format!("\"{}\"", "x".repeat(4001));
        let data = RecordData::parse(RecordType::TXT, &over).unwrap();
        assert_eq!(write(TxtForm::Escaped, RecordType::TXT, &data), None);
        // SVCB as listed, with the trailing dot the API adds.
        let listed = content(json!([1, "svc.example.net.", ["alpn", "h2"]]));
        assert_eq!(
            read(TxtForm::Escaped, RecordType::SVCB, &listed),
            RecordData::parse(RecordType::SVCB, "1 svc.example.net. alpn=h2").unwrap()
        );
        // DS: four elements; the digest in either case reads the same.
        let ds = RecordType::DS;
        let digest = "2bb183af5f22588179a53b0a98631fad1a292118bd0b6e4c3e3ac58e0f2c42b0";
        let lower = read(
            TxtForm::Escaped,
            ds,
            &content(json!([12345, 13, 2, digest])),
        );
        let upper = read(
            TxtForm::Escaped,
            ds,
            &content(json!([12345, 13, 2, digest.to_uppercase()])),
        );
        assert!(lower.is_canonical(), "{lower:?}");
        assert_eq!(lower, upper);
        // The core's DS data (decision 146): its text and its typed view.
        assert_eq!(
            lower,
            RecordData::parse(RecordType::DS, &format!("12345 13 2 {digest}")).unwrap()
        );
        assert_eq!(Ds::from_data(&lower).unwrap().key_tag, 12345);
        // A digest with a sign or an odd length is not DS content.
        for bad in [json!([1, 13, 2, "+a"]), json!([1, 13, 2, "abc"])] {
            assert!(!read(TxtForm::Escaped, ds, &content(bad)).is_canonical());
        }
        assert_eq!(
            write(TxtForm::Escaped, ds, &lower).map(Value::Array),
            Some(json!([12345, 13, 2, digest]))
        );
        // A CAA value with a backslash is listed and read by the TXT rules.
        assert_eq!(
            read(
                TxtForm::Escaped,
                RecordType::CAA,
                &content(json!([0, "issue", "ca\\example.net"]))
            ),
            RecordData::parse(RecordType::CAA, "0 issue \"caexample.net\"").unwrap()
        );
    }

    #[test]
    fn what_no_source_establishes_is_not_sent_at_edgecenter() {
        for (rtype, text) in [
            (RecordType::TXT, "\"quo\\\"te\""),
            (RecordType::TXT, "\"back\\\\slash\""),
            (RecordType::TXT, "\"caf\\195\\169\""),
            (RecordType::TXT, "\" padded\""),
            (RecordType::CAA, "0 issue \"a\\\"b\""),
            (RecordType::MX, "0 ."),
            (RecordType::SRV, "0 0 0 ."),
            (RecordType::CNAME, "we\\.ird.example.org."),
            // PTR is written by the shared code, but EdgeCenter's capabilities do not offer it.
            (RecordType::DNAME, "other.example.net."),
        ] {
            let data = RecordData::parse(rtype, text).unwrap();
            assert_eq!(write(TxtForm::Plain, rtype, &data), None, "{rtype} {text}");
        }
        let long = format!("\"{}\"", "x".repeat(256));
        let data = RecordData::parse(RecordType::TXT, &long).unwrap();
        assert_eq!(write(TxtForm::Plain, RecordType::TXT, &data), None);
    }
}
