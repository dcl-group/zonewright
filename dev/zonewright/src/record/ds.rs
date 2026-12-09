//! DS data (RFC 4034 section 5, design section 4.3).

use super::data::{Rdata, expect_min_fields, field};
use super::text::{self, Token, syntax};
use super::wire::Reader;
use super::{RecordData, RecordError, RecordType};

/// DS data (RFC 4034 section 5.1): the key tag, the algorithm number and the digest type of a
/// DNSKEY of the child zone, and the digest, at least one octet.
///
/// A typed view of canonical [`RecordData`] of type DS, like [`Tlsa`](crate::Tlsa) and
/// [`Sshfp`](crate::Sshfp): no check of the digest's length against its type and no constants
/// for the numbers. Canonical text is `<key tag> <algorithm> <digest type> <hex>`, the numbers
/// in decimal and the digest in lower case without spaces (RFC 4034 section 5.3 writes the
/// digest as case-insensitive hexadecimal and allows whitespace inside it, which parsing
/// accepts). The algorithm is accepted as a number only, not as a mnemonic.
///
/// A DS rrset lives in the parent zone, at the name of a delegation (RFC 4034 section 5,
/// RFC 4035 section 3.1.4.1): [`Provider::set_rrset`](crate::Provider::set_rrset) of one at the
/// zone apex is [`Error::InvalidInput`](crate::Error::InvalidInput), and the inspector asks a
/// DS question at the servers of the parent zone (`Inspector::discover_zone_for`, with the
/// feature `inspector`).
///
/// ```
/// use zonewright::{Ds, RecordData, RecordType};
///
/// let ds = Ds {
///     key_tag: 60485,
///     algorithm: 5,
///     digest_type: 1,
///     digest: vec![0x2b; 20],
/// };
/// let data = ds.to_data()?;
/// assert!(data.as_str().starts_with("60485 5 1 2b2b"));
/// assert_eq!(Ds::from_data(&data)?, ds);
/// assert_eq!(RecordData::parse(RecordType::DS, data.as_str())?, data);
/// # Ok::<(), zonewright::RecordError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ds {
    /// The key tag of the DNSKEY the record refers to (RFC 4034 section 5.1.1, appendix B).
    pub key_tag: u16,
    /// The algorithm number of that DNSKEY (RFC 4034 section 5.1.2).
    pub algorithm: u8,
    /// The digest type (RFC 4034 section 5.1.3).
    pub digest_type: u8,
    /// The digest, at least one octet (RFC 4034 section 5.1.4).
    pub digest: Vec<u8>,
}

impl Ds {
    /// The canonical `RecordData`. Fails for an empty digest.
    pub fn to_data(&self) -> Result<RecordData, RecordError> {
        Rdata::Ds(self.clone()).into_data()
    }

    /// Reads canonical DS data; `NotCanonical` for raw provider text.
    pub fn from_data(data: &RecordData) -> Result<Ds, RecordError> {
        match data.rdata(RecordType::DS)? {
            Rdata::Ds(ds) => Ok(ds),
            _ => Err(syntax("not DS data")),
        }
    }

    /// Text fields: three decimal numbers, then the digest in hex, which may be split into
    /// several fields (RFC 4034 section 5.3).
    pub(crate) fn parse_tokens(tokens: &[Token<'_>]) -> Result<Ds, RecordError> {
        expect_min_fields(tokens, 4)?;
        let digest = text::decode_hex(tokens.get(3..).unwrap_or_default(), "digest")?;
        if digest.is_empty() {
            return Err(syntax("the DS digest is empty"));
        }
        Ok(Ds {
            key_tag: text::parse_u16(field(tokens, 0)?, "key tag")?,
            algorithm: text::parse_u8(field(tokens, 1)?, "algorithm")?,
            digest_type: text::parse_u8(field(tokens, 2)?, "digest type")?,
            digest,
        })
    }

    /// Wire data: key tag (two octets, network order), algorithm, digest type, digest (RFC
    /// 4034 section 5.1).
    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Ds, RecordError> {
        let key_tag = reader.u16()?;
        let algorithm = reader.u8()?;
        let digest_type = reader.u8()?;
        let digest = reader.rest().to_vec();
        if digest.is_empty() {
            return Err(syntax("the DS digest is empty"));
        }
        Ok(Ds {
            key_tag,
            algorithm,
            digest_type,
            digest,
        })
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if self.digest.is_empty() {
            return Err(syntax("the DS digest is empty"));
        }
        out.extend_from_slice(&self.key_tag.to_be_bytes());
        out.extend_from_slice(&[self.algorithm, self.digest_type]);
        out.extend_from_slice(&self.digest);
        Ok(())
    }

    pub(crate) fn write_text(&self, out: &mut String) {
        out.push_str(&format!(
            "{} {} {} ",
            self.key_tag, self.algorithm, self.digest_type
        ));
        text::hex_into(out, &self.digest);
    }
}

#[cfg(test)]
mod tests {
    use super::Ds;
    use crate::record::{RecordData, RecordError, RecordType};

    /// The DS record of RFC 4034 section 5.4.
    const RFC_DIGEST: &str = "2BB183AF5F22588179A53B0A98631FAD1A292118";

    fn rfc_ds() -> Ds {
        let digest = (0..RFC_DIGEST.len() / 2)
            .map(|i| u8::from_str_radix(&RFC_DIGEST[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        Ds {
            key_tag: 60485,
            algorithm: 5,
            digest_type: 1,
            digest,
        }
    }

    #[test]
    fn the_rfc_example_reads_in_its_own_spelling() {
        // RFC 4034 section 5.4 writes the digest in upper case, split in two fields.
        let parsed = RecordData::parse(
            RecordType::DS,
            "60485 5 1 2BB183AF5F22588179A53B0A 98631FAD1A292118",
        )
        .unwrap();
        assert_eq!(
            parsed.as_str(),
            "60485 5 1 2bb183af5f22588179a53b0a98631fad1a292118"
        );
        assert_eq!(Ds::from_data(&parsed).unwrap(), rfc_ds());
        assert_eq!(rfc_ds().to_data().unwrap(), parsed);
    }

    #[test]
    fn text_wire_and_generic_form_agree() {
        let ds = rfc_ds();
        let data = ds.to_data().unwrap();
        let wire = data.to_wire(RecordType::DS).unwrap();
        assert_eq!(wire.len(), 24);
        assert_eq!(&wire[..4], &[0xec, 0x45, 5, 1]);
        assert_eq!(RecordData::from_wire(RecordType::DS, &wire).unwrap(), data);
        // RFC 3597: the generic form of type 43 is converted to the canonical text.
        let mut generic = format!("\\# {} ", wire.len());
        for octet in &wire {
            generic.push_str(&format!("{octet:02X}"));
        }
        assert_eq!(RecordData::parse(RecordType::DS, &generic).unwrap(), data);
        // A TYPE43 spelling of the type is the same type.
        let rtype: RecordType = "TYPE43".parse().unwrap();
        assert_eq!(rtype, RecordType::DS);
        assert_eq!(RecordType::DS.to_string(), "DS");
    }

    #[test]
    fn numbers_are_decimal_and_bounded() {
        let accepted = RecordData::parse(RecordType::DS, "00001 013 02 AB").unwrap();
        assert_eq!(accepted.as_str(), "1 13 2 ab");
        assert_eq!(
            RecordData::parse(RecordType::DS, "65536 13 2 ab"),
            Err(RecordError::OutOfRange { field: "key tag" })
        );
        assert_eq!(
            RecordData::parse(RecordType::DS, "1 256 2 ab"),
            Err(RecordError::OutOfRange { field: "algorithm" })
        );
        assert_eq!(
            RecordData::parse(RecordType::DS, "1 13 256 ab"),
            Err(RecordError::OutOfRange {
                field: "digest type"
            })
        );
        // The algorithm mnemonic of RFC 4034 appendix A.1 is not read.
        assert!(RecordData::parse(RecordType::DS, "1 RSASHA1 1 ab").is_err());
    }

    #[test]
    fn an_empty_or_malformed_digest_and_raw_text_are_refused() {
        let empty = Ds {
            key_tag: 1,
            algorithm: 13,
            digest_type: 2,
            digest: Vec::new(),
        };
        assert!(matches!(empty.to_data(), Err(RecordError::Syntax { .. })));
        assert!(RecordData::parse(RecordType::DS, "1 13 2").is_err());
        assert!(RecordData::parse(RecordType::DS, "1 13 2 abc").is_err());
        assert!(RecordData::parse(RecordType::DS, "1 13 2 zz").is_err());
        assert!(RecordData::parse(RecordType::DS, "\\# 4 0001 0d02").is_err());
        assert!(RecordData::from_wire(RecordType::DS, &[0, 1, 13, 2]).is_err());
        assert!(RecordData::from_wire(RecordType::DS, &[0, 1, 13]).is_err());
        let raw = RecordData::non_canonical("1 13 2 ab");
        assert_eq!(Ds::from_data(&raw), Err(RecordError::NotCanonical));
    }
}
