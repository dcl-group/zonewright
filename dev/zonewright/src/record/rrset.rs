//! Rrsets: all records of one owner name and type.

use super::strings::CharacterStrings;
use super::{RecordData, RecordError, RecordType, RrsetTtl, TxtBoundaries};
use crate::name::DomainName;

/// All records of one owner name and type.
///
/// Members are kept sorted by their text without duplicates, so two sets with the same members
/// are equal. `==` compares name, type, members, TTL and reading; [`RrSet::same_records`]
/// ignores the TTL and the reading.
///
/// A set has a reading of TXT data ([`RrSet::txt_boundaries`]): the joined one, which every set
/// has unless it was built or read in the kept one ([`RrSet::new_txt_kept`],
/// [`TxtBoundaries::Kept`]). A write of a set, and an `Expect::Matches` of it, compare in its
/// reading (design section 4.4).
///
/// Serialized as `{ "name", "type", "ttl", "records": [...] }`, and a set of the kept reading
/// with `"txt_boundaries": "kept"` beside them. `ttl` is a number of seconds, the string
/// `"provider_default"`, or `null` (also when the key is missing) for a set that states no TTL.
/// A canonical record is a string, parsed with [`RecordData::parse`] for the set's type (with
/// [`CharacterStrings::parse`] in a set of the kept reading); a non-canonical one is
/// `{ "raw": text }`. Deserialization restores exactly what was serialized; a `raw` member is
/// never parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RrSet {
    name: DomainName,
    rtype: RecordType,
    ttl: Option<RrsetTtl>,
    records: Vec<RecordData>,
    txt: TxtBoundaries,
}

impl RrSet {
    /// `records` must not be empty. Duplicates are removed and the records are kept sorted by
    /// their text, so two sets with the same members are equal. Every canonical member is
    /// parsed again for `rtype` and must give the same text. CNAME, SOA, DNAME, ALIAS and ANAME
    /// sets hold exactly one record. The set is of the joined reading: a canonical TXT member
    /// whose strings are not the default split of its joined value is
    /// [`RecordError::KeptStringsInJoinedSet`] (such a member belongs in
    /// [`RrSet::new_txt_kept`]).
    ///
    /// A non-canonical member ([`RecordData::is_canonical`] false) is taken as it is, without
    /// any check: such members come from a provider's listing, directly or through a stored
    /// set, and a set that holds them can be built and compared. Whether it can be written is
    /// decided by the write, against what the provider holds at that moment:
    /// [`Provider::set_rrset`](crate::Provider::set_rrset) accepts a non-canonical member only
    /// when the rrset at the provider has a record with exactly that text, and then leaves that
    /// record as the provider has it.
    pub fn new(
        name: DomainName,
        rtype: RecordType,
        ttl: Option<RrsetTtl>,
        records: impl IntoIterator<Item = RecordData>,
    ) -> Result<RrSet, RecordError> {
        let records: Vec<RecordData> = records.into_iter().collect();
        if records.is_empty() {
            return Err(RecordError::EmptySet);
        }
        for (index, record) in records.iter().enumerate() {
            if !record.is_canonical() {
                continue;
            }
            let reparsed =
                RecordData::parse(rtype, record.as_str()).map_err(|_| RecordError::Syntax {
                    detail: format!("record {} is not valid data for the type", index + 1),
                })?;
            if reparsed.as_str() != record.as_str() {
                if rtype == RecordType::TXT && kept_text(record) {
                    return Err(RecordError::KeptStringsInJoinedSet);
                }
                return Err(RecordError::Syntax {
                    detail: format!("record {} is not canonical data for the type", index + 1),
                });
            }
        }
        RrSet::sorted(name, rtype, ttl, records, TxtBoundaries::Joined)
    }

    /// A TXT rrset of the kept reading ([`TxtBoundaries::Kept`]): each record is its
    /// character-strings. Duplicates (the same strings) are merged; records with the same joined
    /// value and other cuts are different records. `records` must not be empty.
    ///
    /// ```
    /// use zonewright::{CharacterStrings, DomainName, RrSet, TxtBoundaries};
    ///
    /// let name = DomainName::parse("printer._ipp._tcp.example.org")?;
    /// let attributes = CharacterStrings::new(["txtvers=1", "rp=printers/1"])?;
    /// let set = RrSet::new_txt_kept(name, None, [attributes])?;
    /// assert_eq!(set.txt_boundaries(), TxtBoundaries::Kept);
    /// assert_eq!(set.records()[0].as_str(), "\"txtvers=1\" \"rp=printers/1\"");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new_txt_kept(
        name: DomainName,
        ttl: Option<RrsetTtl>,
        records: impl IntoIterator<Item = CharacterStrings>,
    ) -> Result<RrSet, RecordError> {
        let records = records
            .into_iter()
            .map(|strings| strings.to_data())
            .collect::<Result<Vec<_>, _>>()?;
        RrSet::sorted(name, RecordType::TXT, ttl, records, TxtBoundaries::Kept)
    }

    /// A set of the given reading from members a client read or a stored set holds: for
    /// [`TxtBoundaries::Kept`] and type TXT, every canonical member must be the canonical text
    /// of its strings; otherwise as [`RrSet::new`].
    pub(crate) fn with_reading(
        name: DomainName,
        rtype: RecordType,
        ttl: Option<RrsetTtl>,
        records: Vec<RecordData>,
        txt: TxtBoundaries,
    ) -> Result<RrSet, RecordError> {
        if txt.for_type(rtype) == TxtBoundaries::Joined {
            return RrSet::new(name, rtype, ttl, records);
        }
        for (index, record) in records.iter().enumerate() {
            if record.is_canonical() && !kept_text(record) {
                return Err(RecordError::Syntax {
                    detail: format!(
                        "record {} is not canonical TXT data of the kept reading",
                        index + 1
                    ),
                });
            }
        }
        RrSet::sorted(name, rtype, ttl, records, TxtBoundaries::Kept)
    }

    /// The set of checked members: sorted, deduplicated, one record for a singleton type.
    fn sorted(
        name: DomainName,
        rtype: RecordType,
        ttl: Option<RrsetTtl>,
        mut records: Vec<RecordData>,
        txt: TxtBoundaries,
    ) -> Result<RrSet, RecordError> {
        if records.is_empty() {
            return Err(RecordError::EmptySet);
        }
        records.sort();
        records.dedup();
        if singleton(rtype) && records.len() > 1 {
            return Err(RecordError::NotSingleton);
        }
        Ok(RrSet {
            name,
            rtype,
            ttl,
            records,
            txt,
        })
    }

    /// [`TxtBoundaries::Kept`] for a set built by [`RrSet::new_txt_kept`], turned by
    /// [`RrSet::with_txt_boundaries`], or read with `TxtBoundaries::Kept`;
    /// [`TxtBoundaries::Joined`] for every other set and every other type.
    #[must_use]
    pub fn txt_boundaries(&self) -> TxtBoundaries {
        self.txt
    }

    /// The same set in the other reading. Kept to joined: each canonical member becomes the
    /// default split of its joined value, duplicates merged. Joined to kept: the members stay as
    /// they are, each the default split of its value. `Kept` for another type than TXT is
    /// [`RecordError::Syntax`]. Non-canonical members are kept as they are.
    pub fn with_txt_boundaries(self, txt: TxtBoundaries) -> Result<RrSet, RecordError> {
        if txt == self.txt {
            return Ok(self);
        }
        match txt {
            TxtBoundaries::Kept => {
                if self.rtype != RecordType::TXT {
                    return Err(RecordError::Syntax {
                        detail: "only a TXT rrset has the kept reading".to_owned(),
                    });
                }
                Ok(RrSet {
                    txt: TxtBoundaries::Kept,
                    ..self
                })
            }
            TxtBoundaries::Joined => {
                let records = self
                    .records
                    .into_iter()
                    .map(|record| {
                        if record.is_canonical() {
                            CharacterStrings::from_data(&record)?.joined().to_data()
                        } else {
                            Ok(record)
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                RrSet::sorted(
                    self.name,
                    self.rtype,
                    self.ttl,
                    records,
                    TxtBoundaries::Joined,
                )
            }
        }
    }

    /// The owner name.
    pub fn name(&self) -> &DomainName {
        &self.name
    }

    /// The record type.
    pub fn rtype(&self) -> RecordType {
        self.rtype
    }

    /// The TTL the set states.
    ///
    /// In a set read from a provider: `Some(Explicit(n))` for a TTL of `n` seconds,
    /// `Some(ProviderDefault)` for a set with no TTL of its own (the provider's default
    /// applies), and `None` when the read cannot tell. In a set passed to a
    /// write: `Some(Explicit(n))` requests `n`, `Some(ProviderDefault)` requests the provider's
    /// default, and `None` requests nothing: an existing rrset keeps its TTL and a new one gets
    /// the client's `ttl` setting. A set read and written back unchanged therefore keeps its
    /// TTL in every case (design section 3.6, `docs/design/03-semantics.md` in the repository).
    pub fn ttl(&self) -> Option<RrsetTtl> {
        self.ttl
    }

    /// The members, sorted by text, without duplicates.
    pub fn records(&self) -> &[RecordData] {
        &self.records
    }

    /// The set has a member with exactly this text and canonical flag.
    pub fn contains(&self, record: &RecordData) -> bool {
        self.records.binary_search(record).is_ok()
    }

    /// Same name, type and members; TTL and reading ignored.
    pub fn same_records(&self, other: &RrSet) -> bool {
        self.name == other.name && self.rtype == other.rtype && self.records == other.records
    }

    /// The same set with another TTL.
    pub fn with_ttl(self, ttl: Option<RrsetTtl>) -> RrSet {
        RrSet { ttl, ..self }
    }
}

/// The types whose rrset holds exactly one record: CNAME, SOA, DNAME, ALIAS and ANAME.
pub(crate) fn singleton(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::CNAME
            | RecordType::SOA
            | RecordType::DNAME
            | RecordType::ALIAS
            | RecordType::ANAME
    )
}

/// The canonical member is the canonical text of the strings it spells.
fn kept_text(record: &RecordData) -> bool {
    CharacterStrings::parse(record.as_str())
        .and_then(|strings| strings.to_data())
        .is_ok_and(|kept| kept.as_str() == record.as_str())
}

/// The serialized value of `txt_boundaries` of a set of the kept reading.
const KEPT: &str = TxtBoundaries::Kept.as_str();
/// The value of the joined reading, accepted when a stored set states it.
const JOINED: &str = TxtBoundaries::Joined.as_str();

/// Serialized shape of an rrset.
#[derive(serde::Serialize)]
struct RrSetOut<'a> {
    name: &'a DomainName,
    #[serde(rename = "type")]
    rtype: RecordType,
    ttl: Option<RrsetTtl>,
    records: &'a [RecordData],
    #[serde(skip_serializing_if = "Option::is_none")]
    txt_boundaries: Option<&'static str>,
}

/// Deserialized shape of an rrset.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RrSetIn {
    name: DomainName,
    #[serde(rename = "type")]
    rtype: RecordType,
    #[serde(default)]
    ttl: Option<RrsetTtl>,
    records: Vec<RecordIn>,
    #[serde(default)]
    txt_boundaries: Option<String>,
}

/// A member as stored: canonical text, or `{ "raw": text }`.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum RecordIn {
    Text(String),
    Raw(RawRecord),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRecord {
    raw: String,
}

impl serde::Serialize for RrSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RrSetOut {
            name: &self.name,
            rtype: self.rtype,
            ttl: self.ttl,
            records: &self.records,
            txt_boundaries: (self.txt == TxtBoundaries::Kept).then_some(KEPT),
        }
        .serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for RrSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;
        let input = RrSetIn::deserialize(deserializer)?;
        let txt = match input.txt_boundaries.as_deref() {
            None | Some(JOINED) => TxtBoundaries::Joined,
            Some(KEPT) => TxtBoundaries::Kept,
            Some(_) => {
                return Err(D::Error::custom("txt_boundaries is \"kept\" or \"joined\""));
            }
        };
        if txt == TxtBoundaries::Kept && input.rtype != RecordType::TXT {
            return Err(D::Error::custom("only a TXT rrset has the kept reading"));
        }
        let mut records = Vec::with_capacity(input.records.len());
        for record in input.records {
            let data = match record {
                RecordIn::Text(text) if txt == TxtBoundaries::Kept => {
                    CharacterStrings::parse(&text)
                        .and_then(|strings| strings.to_data())
                        .map_err(D::Error::custom)?
                }
                RecordIn::Text(text) => {
                    RecordData::parse(input.rtype, &text).map_err(D::Error::custom)?
                }
                // A raw member stays raw: the client that read it may have refused text the strict
                // parser accepts (design section 4.9), so parsing it here could change its meaning.
                RecordIn::Raw(raw) => RecordData::non_canonical(&raw.raw),
            };
            records.push(data);
        }
        RrSet::with_reading(input.name, input.rtype, input.ttl, records, txt)
            .map_err(D::Error::custom)
    }
}
