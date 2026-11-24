//! CAA data (RFC 8659, design section 4.5).

use super::data::{Rdata, expect_fields, field};
use super::text::{self, Token, syntax};
use super::wire::Reader;
use super::{RecordData, RecordError, RecordType};

/// The longest tag.
const MAX_TAG: usize = 255;

/// CAA data: `<flags> <tag> "<value>"`.
///
/// Tags are case-insensitive (RFC 8659 section 4.1: "Matching of tags is case insensitive") and
/// canonical data holds them in lower case, whichever way the data was made: [`Caa::to_data`],
/// the text parser and the wire decoder all lower-case the tag, so `Issue` and `issue` give the
/// same [`RecordData`]. Two `Caa` values are equal when their flags and values are equal and
/// their tags differ at most in the case of ASCII letters; `Caa::from_data(&caa.to_data()?)?`
/// is therefore always equal to `caa`, with its tag in lower case.
#[derive(Clone, Debug)]
pub struct Caa {
    /// Flags; see [`Caa::CRITICAL`].
    pub flags: u8,
    /// The property tag: 1 to 255 characters of `[A-Za-z0-9]`, in either case. A value read by
    /// [`Caa::from_data`] has it in lower case.
    pub tag: String,
    /// The property value, not case-folded and not interpreted.
    pub value: Vec<u8>,
}

impl PartialEq for Caa {
    /// Tags are compared without regard to the case of ASCII letters; flags and values exactly.
    fn eq(&self, other: &Caa) -> bool {
        self.flags == other.flags
            && self.tag.eq_ignore_ascii_case(&other.tag)
            && self.value == other.value
    }
}

impl Eq for Caa {}

impl Caa {
    /// The issuer critical flag.
    pub const CRITICAL: u8 = 0b1000_0000;

    /// The issuer critical flag is set.
    pub fn is_critical(&self) -> bool {
        self.flags & Caa::CRITICAL != 0
    }

    /// The canonical `RecordData`, with the tag in lower case. Fails for a tag that is empty,
    /// longer than 255 characters or has a character outside `[A-Za-z0-9]`.
    pub fn to_data(&self) -> Result<RecordData, RecordError> {
        Rdata::Caa(self.clone()).into_data()
    }

    /// Reads canonical CAA data; `NotCanonical` for raw provider text. The tag is in lower
    /// case.
    pub fn from_data(data: &RecordData) -> Result<Caa, RecordError> {
        match data.rdata(RecordType::CAA)? {
            Rdata::Caa(caa) => Ok(caa),
            _ => Err(syntax("not CAA data")),
        }
    }

    /// The value with its tag in lower case, the canonical shape. The characters of the tag
    /// are checked when the value is encoded.
    pub(crate) fn normalized(mut self) -> Caa {
        self.tag.make_ascii_lowercase();
        self
    }

    pub(crate) fn parse_tokens(tokens: &[Token<'_>]) -> Result<Caa, RecordError> {
        expect_fields(tokens, 3)?;
        let flags = text::parse_u8(field(tokens, 0)?, "flags")?;
        let tag_token = field(tokens, 1)?;
        let tag = tag_token.plain("the tag")?.to_ascii_lowercase();
        check_tag(tag.as_bytes())?;
        let value_token = field(tokens, 2)?;
        if value_token.key.is_some() {
            return Err(syntax("field 3: malformed value"));
        }
        let value = text::unescape(value_token.text, value_token.index)?;
        Ok(Caa { flags, tag, value })
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Caa, RecordError> {
        let flags = reader.u8()?;
        let tag = reader.character_string()?.to_ascii_lowercase();
        check_tag(&tag)?;
        let tag = String::from_utf8(tag).map_err(|_| syntax("the tag is not ASCII"))?;
        let value = reader.rest().to_vec();
        Ok(Caa { flags, tag, value })
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        check_tag(self.tag.as_bytes())?;
        out.push(self.flags);
        let len = u8::try_from(self.tag.len()).map_err(|_| RecordError::TooLong)?;
        out.push(len);
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.value);
        Ok(())
    }

    pub(crate) fn write_text(&self, out: &mut String) {
        out.push_str(&format!("{} {} ", self.flags, self.tag));
        text::quote_into(out, &self.value);
    }
}

/// A tag in canonical shape is 1 to 255 octets of `[a-z0-9]`: the letters RFC 8659 section 4.1
/// allows in either case, lower-cased by every path that builds a value.
fn check_tag(tag: &[u8]) -> Result<(), RecordError> {
    if tag.is_empty() {
        return Err(syntax("the CAA tag is empty"));
    }
    if tag.len() > MAX_TAG {
        return Err(RecordError::TooLong);
    }
    if !tag
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        return Err(syntax("the CAA tag must consist of letters a-z and digits"));
    }
    Ok(())
}
