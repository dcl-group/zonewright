//! SSHFP data (RFC 4255, design section 4.3).

use super::data::Rdata;
use super::text::syntax;
use super::{RecordData, RecordError, RecordType};

/// SSHFP data (RFC 4255): an algorithm number, a fingerprint type and at least one fingerprint
/// octet.
///
/// A typed view of canonical [`RecordData`] of type SSHFP, like [`Tlsa`](crate::Tlsa): no check
/// of the fingerprint's length against its type and no constants for the numbers. Canonical
/// text is `<algorithm> <fingerprint type> <hex>`, the hex in lower case.
///
/// ```
/// use zonewright::{RecordData, RecordType, Sshfp};
///
/// let sshfp = Sshfp {
///     algorithm: 4,
///     fingerprint_type: 2,
///     fingerprint: vec![0xab; 32],
/// };
/// let data = sshfp.to_data()?;
/// assert!(data.as_str().starts_with("4 2 abab"));
/// assert_eq!(Sshfp::from_data(&data)?, sshfp);
/// assert_eq!(RecordData::parse(RecordType::SSHFP, data.as_str())?, data);
/// # Ok::<(), zonewright::RecordError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sshfp {
    /// The public key algorithm (RFC 4255 section 3.1.1).
    pub algorithm: u8,
    /// The fingerprint type (RFC 4255 section 3.1.2).
    pub fingerprint_type: u8,
    /// The fingerprint, at least one octet.
    pub fingerprint: Vec<u8>,
}

impl Sshfp {
    /// The canonical `RecordData`. Fails for an empty fingerprint.
    pub fn to_data(&self) -> Result<RecordData, RecordError> {
        Rdata::Sshfp(self.clone()).into_data()
    }

    /// Reads canonical SSHFP data; `NotCanonical` for raw provider text.
    pub fn from_data(data: &RecordData) -> Result<Sshfp, RecordError> {
        match data.rdata(RecordType::SSHFP)? {
            Rdata::Sshfp(sshfp) => Ok(sshfp),
            _ => Err(syntax("not SSHFP data")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Sshfp;
    use crate::record::{RecordData, RecordError, RecordType};

    #[test]
    fn text_and_wire_round_trip() {
        let sshfp = Sshfp {
            algorithm: 1,
            fingerprint_type: 1,
            fingerprint: vec![0x12, 0x34, 0xAB],
        };
        let data = sshfp.to_data().unwrap();
        assert_eq!(data.as_str(), "1 1 1234ab");
        assert_eq!(Sshfp::from_data(&data).unwrap(), sshfp);
        let wire = data.to_wire(RecordType::SSHFP).unwrap();
        assert_eq!(wire, [1, 1, 0x12, 0x34, 0xab]);
        let back = RecordData::from_wire(RecordType::SSHFP, &wire).unwrap();
        assert_eq!(Sshfp::from_data(&back).unwrap(), sshfp);
        // The text form accepts the fingerprint in several fields and in upper case.
        let parsed = RecordData::parse(RecordType::SSHFP, "1 1 12 34AB").unwrap();
        assert_eq!(parsed, data);
    }

    #[test]
    fn an_empty_fingerprint_and_raw_text_are_refused() {
        let empty = Sshfp {
            algorithm: 1,
            fingerprint_type: 1,
            fingerprint: Vec::new(),
        };
        assert!(matches!(empty.to_data(), Err(RecordError::Syntax { .. })));
        assert!(RecordData::from_wire(RecordType::SSHFP, &[1, 1]).is_err());
        let raw = RecordData::non_canonical("1 1 1234");
        assert_eq!(Sshfp::from_data(&raw), Err(RecordError::NotCanonical));
    }
}
