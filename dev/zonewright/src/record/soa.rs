//! SOA data and the fields of a zone's SOA (design sections 3.10 and 4.3).

use std::fmt;

use super::data::Rdata;
use super::text::syntax;
use super::{RecordData, RecordError, RecordType, RrsetTtl};
use crate::name::TargetName;

/// SOA data (RFC 1035 section 3.3.13). Times in seconds; text parsing also accepts the BIND unit
/// suffixes for the four times (design section 4.3).
///
/// A typed view of canonical [`RecordData`] of type SOA. Canonical text is the seven fields
/// separated by one space, the names absolute and the times in seconds.
///
/// ```
/// use zonewright::{RecordData, RecordType, Soa, TargetName};
///
/// let data = RecordData::parse(
///     RecordType::SOA,
///     "ns1.example.org. hostmaster.example.org. 2026120801 2h 15m 2w 1h",
/// )?;
/// assert_eq!(
///     data.as_str(),
///     "ns1.example.org. hostmaster.example.org. 2026120801 7200 900 1209600 3600"
/// );
/// let soa = Soa::from_data(&data)?;
/// assert_eq!(soa.mname, TargetName::parse("ns1.example.org.")?);
/// assert_eq!(soa.minimum, 3600);
/// assert_eq!(soa.to_data()?, data);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Soa {
    /// MNAME, the primary name server.
    pub mname: TargetName,
    /// RNAME, the responsible person's mailbox as a name (`hostmaster.example.org.`; the first
    /// label is the local part, a dot inside it is escaped, `first\.last.example.org.`).
    pub rname: TargetName,
    /// SERIAL.
    pub serial: u32,
    /// REFRESH, seconds.
    pub refresh: u32,
    /// RETRY, seconds.
    pub retry: u32,
    /// EXPIRE, seconds.
    pub expire: u32,
    /// MINIMUM, seconds: the TTL of negative answers (RFC 2308 section 4).
    pub minimum: u32,
}

impl Soa {
    /// The canonical `RecordData`.
    pub fn to_data(&self) -> Result<RecordData, RecordError> {
        Rdata::Soa(self.clone()).into_data()
    }

    /// Reads canonical SOA data; `NotCanonical` for raw provider text.
    pub fn from_data(data: &RecordData) -> Result<Soa, RecordError> {
        match data.rdata(RecordType::SOA)? {
            Rdata::Soa(soa) => Ok(soa),
            _ => Err(syntax("not SOA data")),
        }
    }
}

/// A field of the SOA record, or the TTL of the SOA rrset. Exhaustive: RFC 1035 fixes the fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SoaField {
    /// MNAME.
    Mname,
    /// RNAME.
    Rname,
    /// SERIAL.
    Serial,
    /// REFRESH.
    Refresh,
    /// RETRY.
    Retry,
    /// EXPIRE.
    Expire,
    /// MINIMUM.
    Minimum,
    /// The TTL of the SOA rrset.
    Ttl,
}

impl SoaField {
    /// Every field, in order.
    pub const ALL: [SoaField; 8] = [
        SoaField::Mname,
        SoaField::Rname,
        SoaField::Serial,
        SoaField::Refresh,
        SoaField::Retry,
        SoaField::Expire,
        SoaField::Minimum,
        SoaField::Ttl,
    ];

    /// Stable snake_case identifier, the same as `Display`: `"mname"`, `"rname"`, `"serial"`,
    /// `"refresh"`, `"retry"`, `"expire"`, `"minimum"`, `"ttl"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            SoaField::Mname => "mname",
            SoaField::Rname => "rname",
            SoaField::Serial => "serial",
            SoaField::Refresh => "refresh",
            SoaField::Retry => "retry",
            SoaField::Expire => "expire",
            SoaField::Minimum => "minimum",
            SoaField::Ttl => "ttl",
        }
    }
}

impl fmt::Display for SoaField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Fields of a zone's SOA record, each optional: what
/// [`Provider::get_soa`](crate::Provider::get_soa) reports (`None`: the provider does not report
/// that field) and what [`Provider::update_soa`](crate::Provider::update_soa) changes (`None`:
/// leave it). Exhaustive: the fields are those of RFC 1035 section 3.3.13 and the TTL of the SOA
/// rrset.
///
/// ```
/// use zonewright::{SoaField, SoaFields};
///
/// let update = SoaFields {
///     minimum: Some(300),
///     refresh: Some(3600),
///     ..SoaFields::default()
/// };
/// assert_eq!(
///     update.named().collect::<Vec<_>>(),
///     [SoaField::Refresh, SoaField::Minimum]
/// );
/// assert!(!update.is_empty());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SoaFields {
    /// MNAME, the primary name server.
    pub mname: Option<TargetName>,
    /// RNAME, the responsible person's mailbox as a name (`hostmaster.example.org.`; the first
    /// label is the local part, a dot inside it is escaped, `first\.last.example.org.`).
    pub rname: Option<TargetName>,
    /// SERIAL.
    pub serial: Option<u32>,
    /// REFRESH, seconds.
    pub refresh: Option<u32>,
    /// RETRY, seconds.
    pub retry: Option<u32>,
    /// EXPIRE, seconds.
    pub expire: Option<u32>,
    /// MINIMUM, seconds: the TTL of negative answers (RFC 2308 section 4).
    pub minimum: Option<u32>,
    /// The TTL of the SOA rrset.
    pub ttl: Option<RrsetTtl>,
}

impl SoaFields {
    /// Every field of `soa`, with the TTL given.
    #[must_use]
    pub fn of(soa: &Soa, ttl: Option<RrsetTtl>) -> SoaFields {
        SoaFields {
            mname: Some(soa.mname.clone()),
            rname: Some(soa.rname.clone()),
            serial: Some(soa.serial),
            refresh: Some(soa.refresh),
            retry: Some(soa.retry),
            expire: Some(soa.expire),
            minimum: Some(soa.minimum),
            ttl,
        }
    }

    /// The fields that are `Some`, in the order of [`SoaField`].
    pub fn named(&self) -> impl Iterator<Item = SoaField> + '_ {
        SoaField::ALL
            .into_iter()
            .filter(move |field| self.has(*field))
    }

    /// No field is `Some`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.named().next().is_none()
    }

    /// The SOA record these fields make, when the seven fields of the record are all `Some`.
    #[must_use]
    pub fn soa(&self) -> Option<Soa> {
        Some(Soa {
            mname: self.mname.clone()?,
            rname: self.rname.clone()?,
            serial: self.serial?,
            refresh: self.refresh?,
            retry: self.retry?,
            expire: self.expire?,
            minimum: self.minimum?,
        })
    }

    /// `field` is `Some`.
    pub(crate) fn has(&self, field: SoaField) -> bool {
        match field {
            SoaField::Mname => self.mname.is_some(),
            SoaField::Rname => self.rname.is_some(),
            SoaField::Serial => self.serial.is_some(),
            SoaField::Refresh => self.refresh.is_some(),
            SoaField::Retry => self.retry.is_some(),
            SoaField::Expire => self.expire.is_some(),
            SoaField::Minimum => self.minimum.is_some(),
            SoaField::Ttl => self.ttl.is_some(),
        }
    }

    /// `field` is `Some` in both and equal.
    // Used by the SOA layer (`crate::soa`), which a build without a record-level client lacks.
    #[cfg_attr(not(feature = "__rrsets"), allow(dead_code))]
    pub(crate) fn same(&self, other: &SoaFields, field: SoaField) -> bool {
        fn both<T: PartialEq>(a: Option<&T>, b: Option<&T>) -> bool {
            matches!((a, b), (Some(a), Some(b)) if a == b)
        }
        match field {
            SoaField::Mname => both(self.mname.as_ref(), other.mname.as_ref()),
            SoaField::Rname => both(self.rname.as_ref(), other.rname.as_ref()),
            SoaField::Serial => both(self.serial.as_ref(), other.serial.as_ref()),
            SoaField::Refresh => both(self.refresh.as_ref(), other.refresh.as_ref()),
            SoaField::Retry => both(self.retry.as_ref(), other.retry.as_ref()),
            SoaField::Expire => both(self.expire.as_ref(), other.expire.as_ref()),
            SoaField::Minimum => both(self.minimum.as_ref(), other.minimum.as_ref()),
            SoaField::Ttl => both(self.ttl.as_ref(), other.ttl.as_ref()),
        }
    }

    /// These fields with every field `update` names replaced by its value.
    // Used by the SOA layer (`crate::soa`), which a build without a record-level client lacks.
    #[cfg_attr(not(feature = "__rrsets"), allow(dead_code))]
    pub(crate) fn updated_by(&self, update: &SoaFields) -> SoaFields {
        SoaFields {
            mname: update.mname.clone().or_else(|| self.mname.clone()),
            rname: update.rname.clone().or_else(|| self.rname.clone()),
            serial: update.serial.or(self.serial),
            refresh: update.refresh.or(self.refresh),
            retry: update.retry.or(self.retry),
            expire: update.expire.or(self.expire),
            minimum: update.minimum.or(self.minimum),
            ttl: update.ttl.or(self.ttl),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Soa, SoaField, SoaFields};
    use crate::name::TargetName;
    use crate::record::{RecordData, RecordError, RecordType, RrsetTtl};

    fn soa() -> Soa {
        Soa {
            mname: TargetName::parse("ns1.example.org.").unwrap(),
            rname: TargetName::parse("first\\.last.example.org.").unwrap(),
            serial: 4_294_967_295,
            refresh: 7200,
            retry: 900,
            expire: 1_209_600,
            minimum: 300,
        }
    }

    #[test]
    fn text_and_wire_round_trip() {
        let soa = soa();
        let data = soa.to_data().unwrap();
        assert_eq!(
            data.as_str(),
            "ns1.example.org. first\\.last.example.org. 4294967295 7200 900 1209600 300"
        );
        assert_eq!(Soa::from_data(&data).unwrap(), soa);
        let wire = data.to_wire(RecordType::SOA).unwrap();
        let back = RecordData::from_wire(RecordType::SOA, &wire).unwrap();
        assert_eq!(back, data);
        assert_eq!(Soa::from_data(&back).unwrap(), soa);
    }

    #[test]
    fn unit_suffixes_and_raw_text() {
        let data = RecordData::parse(
            RecordType::SOA,
            "ns1.example.org. h.example.org. 1 1w 1d 4w 1h",
        )
        .unwrap();
        let soa = Soa::from_data(&data).unwrap();
        assert_eq!(
            (soa.refresh, soa.retry, soa.expire, soa.minimum),
            (604_800, 86_400, 2_419_200, 3600)
        );
        let raw = RecordData::non_canonical("ns1 h 1 2 3 4 5");
        assert_eq!(Soa::from_data(&raw), Err(RecordError::NotCanonical));
    }

    #[test]
    fn fields() {
        let ttl = RrsetTtl::from_secs(3600).unwrap();
        let all = SoaFields::of(&soa(), Some(ttl));
        assert_eq!(all.named().collect::<Vec<_>>(), SoaField::ALL);
        assert_eq!(all.soa(), Some(soa()));
        let none = SoaFields::default();
        assert!(none.is_empty());
        assert_eq!(none.named().count(), 0);
        assert_eq!(none.soa(), None);
        let some = SoaFields {
            serial: Some(7),
            ttl: Some(ttl),
            ..SoaFields::default()
        };
        assert_eq!(
            some.named().collect::<Vec<_>>(),
            [SoaField::Serial, SoaField::Ttl]
        );
        let updated = all.updated_by(&some);
        assert_eq!(updated.serial, Some(7));
        assert_eq!(updated.mname, all.mname);
        assert!(updated.same(&some, SoaField::Serial));
        assert!(!updated.same(&all, SoaField::Serial));
        assert!(!none.same(&none, SoaField::Serial));
        let names: Vec<String> = SoaField::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            names,
            [
                "mname", "rname", "serial", "refresh", "retry", "expire", "minimum", "ttl"
            ]
        );
    }
}
