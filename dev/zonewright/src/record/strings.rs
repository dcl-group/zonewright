//! TXT records as their character-strings, and the two readings of TXT data (design section 4.4).

use super::text::{self, Reading, Token, syntax};
use super::txt::CHUNK;
use super::wire::{self, MAX_RDATA, Reader};
use super::{RecordData, RecordError, RecordType, Txt};

/// A TXT record as its character-strings (RFC 1035 section 3.3.14), each cut where its writer
/// cut it.
///
/// [`Txt`] is the value of a TXT record: its octets joined, wherever the strings were cut (design
/// section 4.4). Most uses mean that value (SPF, DKIM, DMARC, the ACME challenge). Some records
/// mean the strings: a DNS-SD attribute list holds one `key=value` per string (RFC 6763 section
/// 6). Such a record is written in a set built with [`RrSet::new_txt_kept`] and read back with
/// [`TxtBoundaries::Kept`].
///
/// At least one string; each of 0 to 255 octets; at most 65535 octets of RDATA. An empty string is
/// a string: `["a", "", "b"]` and `["a", "b"]` are different records with the same joined value.
///
/// ```
/// use zonewright::{CharacterStrings, Txt};
///
/// let record = CharacterStrings::new(["txtvers=1", "path=/printer"])?;
/// assert_eq!(record.strings().len(), 2);
/// assert_eq!(record.joined(), Txt::new("txtvers=1path=/printer")?);
/// assert!(!record.is_default_split());
/// assert_eq!(
///     record.to_data()?.as_str(),
///     "\"txtvers=1\" \"path=/printer\""
/// );
/// # Ok::<(), zonewright::RecordError>(())
/// ```
///
/// [`RrSet::new_txt_kept`]: crate::RrSet::new_txt_kept
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CharacterStrings(Vec<Vec<u8>>);

impl CharacterStrings {
    /// The record of these strings. [`RecordError::Syntax`] for no string;
    /// [`RecordError::TooLong`] for a string over 255 octets or RDATA over 65535 octets (each
    /// string takes its length and one octet more).
    pub fn new<I>(strings: I) -> Result<CharacterStrings, RecordError>
    where
        I: IntoIterator,
        I::Item: Into<Vec<u8>>,
    {
        let strings: Vec<Vec<u8>> = strings.into_iter().map(Into::into).collect();
        if strings.is_empty() {
            return Err(syntax("a TXT record needs at least one character-string"));
        }
        let mut rdata = 0usize;
        for string in &strings {
            if string.len() > CHUNK {
                return Err(RecordError::TooLong);
            }
            rdata = rdata.saturating_add(string.len() + 1);
        }
        if rdata > MAX_RDATA {
            return Err(RecordError::TooLong);
        }
        Ok(CharacterStrings(strings))
    }

    /// The strings the crate writes for a joined value: 255-octet strings and a shorter last one;
    /// one empty string for empty data.
    #[must_use]
    pub fn from_txt(value: &Txt) -> CharacterStrings {
        let data = value.as_bytes();
        if data.is_empty() {
            return CharacterStrings(vec![Vec::new()]);
        }
        CharacterStrings(data.chunks(CHUNK).map(<[u8]>::to_vec).collect())
    }

    /// The strings, in order.
    #[must_use]
    pub fn strings(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// The joined value. Never fails: the strings of one RDATA hold at most 65279 octets, the
    /// most a [`Txt`] holds.
    #[must_use]
    pub fn joined(&self) -> Txt {
        Txt::from_joined(self.0.concat())
    }

    /// The strings are those [`CharacterStrings::from_txt`] gives for the joined value.
    #[must_use]
    pub fn is_default_split(&self) -> bool {
        *self == CharacterStrings::from_txt(&self.joined())
    }

    /// Zone-file text, strings kept: quoted strings separated by whitespace, or one unquoted
    /// field, with the escapes of design section 4.4; the generic form `\# <length> <hex>` is
    /// read as wire data. A string over 255 octets is [`RecordError::TooLong`], never cut. The
    /// strict reading of design section 4.1 applies: a closing quote is followed by whitespace
    /// or the end of the text.
    ///
    /// [`RecordData::parse`] of the same text joins the strings; this is the way to keep them:
    /// `CharacterStrings::parse(text)?.to_data()`.
    pub fn parse(text: &str) -> Result<CharacterStrings, RecordError> {
        CharacterStrings::parse_as(text, Reading::Strict)
    }

    /// [`CharacterStrings::parse`] in the given reading (the provider reading for a client's
    /// answer, design section 4.1).
    pub(crate) fn parse_as(input: &str, reading: Reading) -> Result<CharacterStrings, RecordError> {
        let tokens = text::tokenize(input, reading)?;
        match tokens.as_slice() {
            [] => Err(syntax("no data")),
            [first, ..] if first.is_plain() && first.text == "\\#" => {
                let data = super::data::parse_generic(&tokens)?;
                CharacterStrings::decode(&data)
            }
            [single] if single.is_plain() => {
                CharacterStrings::new([text::unescape(single.text, single.index)?])
            }
            tokens => CharacterStrings::new(quoted_strings(tokens)?),
        }
    }

    /// Canonical [`RecordData`] of type TXT, strings kept: each string quoted, separated by one
    /// space. For a default split the same value as [`Txt::to_data`] of the joined value.
    pub fn to_data(&self) -> Result<RecordData, RecordError> {
        // The constructors keep the bounds, so the text always has a wire form.
        Ok(RecordData::canonical(self.write_text()))
    }

    /// The strings canonical TXT data spells; [`RecordError::NotCanonical`] for raw provider
    /// text.
    pub fn from_data(data: &RecordData) -> Result<CharacterStrings, RecordError> {
        if !data.is_canonical() {
            return Err(RecordError::NotCanonical);
        }
        CharacterStrings::parse(data.as_str())
    }

    /// Reads uncompressed wire-format TXT RDATA, strings kept.
    pub(crate) fn decode(rdata: &[u8]) -> Result<CharacterStrings, RecordError> {
        if rdata.len() > MAX_RDATA {
            return Err(RecordError::TooLong);
        }
        let mut reader = Reader::new(rdata);
        if reader.is_empty() {
            return Err(syntax("TXT data needs at least one character-string"));
        }
        let mut strings = Vec::new();
        while !reader.is_empty() {
            strings.push(reader.character_string()?.to_vec());
        }
        CharacterStrings::new(strings)
    }

    /// Wire-format RDATA: each string with its length octet.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        for string in &self.0 {
            wire::push_character_string(&mut out, string)?;
        }
        if out.len() > MAX_RDATA {
            return Err(RecordError::TooLong);
        }
        Ok(out)
    }

    /// The canonical text: each string quoted, one space between them.
    fn write_text(&self) -> String {
        let mut out = String::new();
        for (index, string) in self.0.iter().enumerate() {
            if index > 0 {
                out.push(' ');
            }
            text::quote_into(&mut out, string);
        }
        out
    }
}

impl From<&Txt> for CharacterStrings {
    /// [`CharacterStrings::from_txt`].
    fn from(value: &Txt) -> CharacterStrings {
        CharacterStrings::from_txt(value)
    }
}

/// The strings of quoted fields; an unquoted field among several is refused, as in [`Txt`].
fn quoted_strings(tokens: &[Token<'_>]) -> Result<Vec<Vec<u8>>, RecordError> {
    tokens
        .iter()
        .map(|token| {
            if !token.quoted || token.key.is_some() {
                return Err(syntax(format!(
                    "field {}: TXT data is either quoted strings or one unquoted field without \
                     whitespace",
                    token.index
                )));
            }
            text::unescape(token.text, token.index)
        })
        .collect()
}

/// How TXT records are read and compared (design section 4.4).
///
/// # Unknown variants
///
/// `#[non_exhaustive]`. Read an unknown variant as `Kept`: treating it as `Joined` could call two
/// different records equal.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TxtBoundaries {
    /// A TXT record is its joined octets: read with the provider's strings joined and cut again
    /// at 255, written in 255-octet strings, compared as the joined value. The reading of every
    /// operation that takes no `TxtBoundaries`.
    #[default]
    Joined,
    /// A TXT record is its character-strings: written as given, read as the provider stores and
    /// serves them, compared string by string. Offered where
    /// [`Capabilities::txt_boundaries`](crate::Capabilities::txt_boundaries) is
    /// [`TxtBoundarySupport::Kept`](crate::TxtBoundarySupport::Kept).
    Kept,
}

impl TxtBoundaries {
    /// Stable snake_case identifier: `"joined"` or `"kept"`, the value a stored kept
    /// [`RrSet`](crate::RrSet) carries under `txt_boundaries`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TxtBoundaries::Joined => "joined",
            TxtBoundaries::Kept => "kept",
        }
    }

    /// The reading in which an operation on `rtype` reads: `Kept` only for TXT, every other type
    /// is read as `Joined` whatever was asked.
    pub(crate) fn for_type(self, rtype: RecordType) -> TxtBoundaries {
        if rtype == RecordType::TXT {
            self
        } else {
            TxtBoundaries::Joined
        }
    }
}

/// Whether canonical `text` of type TXT spells its strings as the default split of its joined
/// value: what every canonical TXT value of the joined reading does.
#[cfg_attr(not(feature = "inspector"), allow(dead_code))]
pub(crate) fn is_joined_text(text: &str) -> bool {
    CharacterStrings::parse(text).is_ok_and(|strings| strings.is_default_split())
}

#[cfg(test)]
mod tests {
    use super::{CharacterStrings, TxtBoundaries, is_joined_text};
    use crate::record::{RecordData, RecordError, RecordType, Txt};

    fn strings(parts: &[&[u8]]) -> CharacterStrings {
        CharacterStrings::new(parts.iter().map(|p| p.to_vec())).unwrap()
    }

    #[test]
    fn bounds() {
        assert!(matches!(
            CharacterStrings::new(Vec::<Vec<u8>>::new()),
            Err(RecordError::Syntax { .. })
        ));
        assert!(CharacterStrings::new([vec![b'a'; 255]]).is_ok());
        assert_eq!(
            CharacterStrings::new([vec![b'a'; 256]]),
            Err(RecordError::TooLong)
        );
        // 256 strings of 255 octets: 65536 octets of RDATA.
        assert_eq!(
            CharacterStrings::new(vec![vec![b'a'; 255]; 256]),
            Err(RecordError::TooLong)
        );
        // 257 strings of 254 octets: 65535 octets, the most there is.
        let most = CharacterStrings::new(vec![vec![b'a'; 254]; 257]).unwrap();
        assert_eq!(most.encode().unwrap().len(), 65_535);
        assert_eq!(most.joined().as_bytes().len(), 257 * 254);
        // An empty string is a string.
        assert_eq!(strings(&[b""]).strings(), [Vec::<u8>::new()]);
        assert_ne!(strings(&[b"a", b"", b"b"]), strings(&[b"a", b"b"]));
        assert_eq!(
            strings(&[b"a", b"", b"b"]).joined(),
            strings(&[b"a", b"b"]).joined()
        );
    }

    #[test]
    fn the_default_split() {
        let empty = Txt::new("").unwrap();
        assert_eq!(CharacterStrings::from_txt(&empty), strings(&[b""]));
        let long = Txt::new(vec![b'x'; 300]).unwrap();
        let split = CharacterStrings::from(&long);
        assert_eq!(
            split.strings().iter().map(Vec::len).collect::<Vec<_>>(),
            [255, 45]
        );
        assert!(split.is_default_split());
        assert_eq!(split.joined(), long);
        assert!(strings(&[b"abc"]).is_default_split());
        assert!(!strings(&[b"ab", b"c"]).is_default_split());
        assert!(!strings(&[b"abc", b""]).is_default_split());
        // The canonical text of a default split is the text of the joined value.
        for value in [empty, long, Txt::new("v=spf1 -all").unwrap()] {
            assert_eq!(
                CharacterStrings::from_txt(&value).to_data().unwrap(),
                value.to_data().unwrap()
            );
        }
    }

    #[test]
    fn parse_keeps_the_strings() {
        assert_eq!(
            CharacterStrings::parse("\"a\" \"\" \"b\"").unwrap(),
            strings(&[b"a", b"", b"b"])
        );
        assert_eq!(
            CharacterStrings::parse("plain").unwrap(),
            strings(&[b"plain"])
        );
        assert_eq!(
            CharacterStrings::parse(" \"a\\\"b\"\t\"\\255\" ").unwrap(),
            strings(&[b"a\"b", &[255]])
        );
        // The generic form is wire data.
        assert_eq!(
            CharacterStrings::parse("\\# 5 0161026263").unwrap(),
            strings(&[b"a", b"bc"])
        );
        // A string over 255 octets is never cut.
        let long = format!("\"{}\"", "a".repeat(256));
        assert_eq!(CharacterStrings::parse(&long), Err(RecordError::TooLong));
        assert_eq!(
            CharacterStrings::parse(&"a".repeat(256)),
            Err(RecordError::TooLong)
        );
        // The strict reading: a closing quote ends its field.
        for refused in ["\"a\"\"b\"", "\"a\" b", "a b", "", "\"open"] {
            assert!(CharacterStrings::parse(refused).is_err(), "{refused}");
        }
        // The provider reading takes quoted strings with nothing between them.
        assert_eq!(
            CharacterStrings::parse_as("\"a\"\"b\"", crate::record::text::Reading::Provider)
                .unwrap(),
            strings(&[b"a", b"b"])
        );
    }

    #[test]
    fn round_trips_through_data_and_wire() {
        for record in [
            strings(&[b"a", b"", b"b"]),
            strings(&[b"txtvers=1", b"path=/printer"]),
            strings(&[&[b'x'; 255], &[b'y'; 255], b"z"]),
            strings(&[&[b'x'; 100], &[b'y'; 200]]),
            strings(&[b""]),
            strings(&[&[0, 255, b'"', b'\\']]),
        ] {
            let data = record.to_data().unwrap();
            assert!(data.is_canonical());
            assert_eq!(CharacterStrings::from_data(&data).unwrap(), record);
            assert_eq!(CharacterStrings::parse(data.as_str()).unwrap(), record);
            // The wire form is the strings as they are.
            let wire = data.to_wire(RecordType::TXT).unwrap();
            assert_eq!(wire, record.encode().unwrap());
            assert_eq!(CharacterStrings::decode(&wire).unwrap(), record);
            // The joined reading of the same text, and of the wire, joins.
            let joined = record.joined();
            assert_eq!(Txt::from_data(&data).unwrap(), joined);
            assert_eq!(
                RecordData::parse(RecordType::TXT, data.as_str()).unwrap(),
                joined.to_data().unwrap()
            );
            assert_eq!(
                RecordData::from_wire(RecordType::TXT, &wire).unwrap(),
                joined.to_data().unwrap()
            );
            assert_eq!(is_joined_text(data.as_str()), record.is_default_split());
        }
        let raw = RecordData::non_canonical("\"a\" \"b\"");
        assert_eq!(
            CharacterStrings::from_data(&raw),
            Err(RecordError::NotCanonical)
        );
    }

    #[test]
    fn the_wire_form_of_joined_text_is_unchanged() {
        for value in [
            Txt::new("").unwrap(),
            Txt::new("v").unwrap(),
            Txt::new(vec![b'q'; 600]).unwrap(),
        ] {
            let data = value.to_data().unwrap();
            let mut expected = Vec::new();
            value.encode(&mut expected).unwrap();
            assert_eq!(data.to_wire(RecordType::TXT).unwrap(), expected);
        }
    }

    #[test]
    fn a_type_other_than_txt_reads_joined() {
        assert_eq!(
            TxtBoundaries::Kept.for_type(RecordType::TXT),
            TxtBoundaries::Kept
        );
        assert_eq!(
            TxtBoundaries::Kept.for_type(RecordType::A),
            TxtBoundaries::Joined
        );
        assert_eq!(TxtBoundaries::default(), TxtBoundaries::Joined);
        assert_eq!(TxtBoundaries::Joined.as_str(), "joined");
        assert_eq!(TxtBoundaries::Kept.as_str(), "kept");
    }
}
