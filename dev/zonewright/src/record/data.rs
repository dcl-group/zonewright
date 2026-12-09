//! `RecordData` and the per-type dispatch between text, wire and canonical form
//! (design sections 2.2 and 4).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use super::strings::CharacterStrings;
use super::text::{self, Reading, Token, syntax};
use super::wire::{MAX_RDATA, Reader};
use super::{Caa, Ds, Mx, RecordError, RecordType, Soa, Srv, Sshfp, Svcb, Tlsa, Txt};
use crate::name::{DomainName, TargetName};

/// The RDATA of one record in normalized zone-file text form (design section 4,
/// `docs/design/04-normalization.md` in the repository).
///
/// Two values are equal exactly when their text (and canonical flag) is equal. `RecordData` does
/// not know its type; the [`RrSet`](super::RrSet) holding it does.
///
/// Canonical TXT text spells its character-strings exactly as the wire form holds them. Every
/// constructor of the joined reading ([`RecordData::parse`], [`RecordData::from_wire`],
/// [`Txt::to_data`]) gives the joined value cut into 255-octet strings;
/// [`CharacterStrings::to_data`](crate::CharacterStrings::to_data) gives the strings a record
/// was written in (design section 4.4).
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RecordData {
    text: String,
    canonical: bool,
}

impl RecordData {
    /// Strict parse of presentation-format RDATA. Domain names without a trailing dot are taken
    /// as absolute. Fails for text that is not valid for `rtype`.
    ///
    /// TXT data is read in the joined reading: the strings are joined and cut again at 255
    /// octets, so `"ab" "cd"` gives `"abcd"`. To keep the strings, parse with
    /// `CharacterStrings::parse(text)?.to_data()` ([`CharacterStrings`](crate::CharacterStrings)).
    ///
    /// Fields are separated by spaces or tabs, and a closing quote ends its field: `"a" "b"` is
    /// two strings, while `"a""b"`, `"a"b` and the SVCB parameters `alpn="h2"port=443` are
    /// [`RecordError::Syntax`], not two fields.
    ///
    /// This is the rule for text an application passes in, here, to
    /// [`RecordData::parse_relative`] and in a stored [`RrSet`](super::RrSet). It does not
    /// decide how a client reads a provider's answer: a provider's text in which a closing
    /// quote runs into the next field is read as two fields, as before 0.3.0 (design section
    /// 4.1, `docs/design/04-normalization.md` in the repository).
    pub fn parse(rtype: RecordType, text: &str) -> Result<RecordData, RecordError> {
        Rdata::parse_text(rtype, text, None)?.into_data()
    }

    /// Zone-file semantics: a domain name without a trailing dot is relative to `origin`,
    /// and "@" is `origin`. TXT data is joined as by [`RecordData::parse`].
    pub fn parse_relative(
        rtype: RecordType,
        text: &str,
        origin: &DomainName,
    ) -> Result<RecordData, RecordError> {
        Rdata::parse_text(rtype, text, Some(origin))?.into_data()
    }

    /// From uncompressed wire-format RDATA. Pseudo-types have no wire form. TXT data is joined
    /// as by [`RecordData::parse`]. To keep the strings of wire data, parse its generic form:
    /// `CharacterStrings::parse("\\# <length> <hex>")` ([`CharacterStrings`]); the inspector
    /// reports the strings of a served record itself (`TxtStrings::strings`).
    ///
    /// [`CharacterStrings`]: crate::CharacterStrings
    ///
    /// Wire data that is malformed for `rtype` is an error and is never repaired. For SVCB and
    /// HTTPS that includes parameter keys, and the keys listed by `mandatory`, that are not in
    /// strictly increasing order (RFC 9460 sections 2.2 and 8), although text and typed input
    /// may give both in any order. The generic form `\# <length> <hex>` in text is wire data
    /// and is read by the same rules. The inspector reports an answer with such a record as
    /// `Answer::Failed` for that server, as it does for any RDATA it cannot read; the RFC 2136
    /// client lists such a record as non-canonical data in the generic form.
    pub fn from_wire(rtype: RecordType, rdata: &[u8]) -> Result<RecordData, RecordError> {
        if rtype.is_pseudo() {
            return Err(syntax("pseudo-types have no wire form"));
        }
        if rdata.len() > MAX_RDATA {
            return Err(RecordError::TooLong);
        }
        Rdata::decode_wire(Kind::of(rtype), rdata)?.into_data()
    }

    /// Wire-format RDATA without name compression. Fails for non-canonical data and
    /// pseudo-types. TXT data is encoded in the character-strings its text spells.
    pub fn to_wire(&self, rtype: RecordType) -> Result<Vec<u8>, RecordError> {
        if !self.canonical {
            return Err(RecordError::NotCanonical);
        }
        if rtype.is_pseudo() {
            return Err(syntax("pseudo-types have no wire form"));
        }
        // Canonical TXT text spells its strings (design section 4.4). Text that is not a list of
        // strings of at most 255 octets (another type's canonical text asked for as TXT) is read
        // in the joined reading, as before.
        if Kind::of(rtype) == Kind::Txt
            && let Ok(strings) = CharacterStrings::parse(&self.text)
        {
            return strings.encode();
        }
        Rdata::parse_text(rtype, &self.text, None)?
            .normalize()?
            .encode_wire()
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// False for a value a provider returned that the crate could not parse, or whose reading
    /// at that provider is not established; such a value is kept as the provider's text and
    /// compares by that text (design section 4.9, `docs/design/04-normalization.md` in the
    /// repository). It is never equal to a canonical value, also one of the same text.
    ///
    /// A non-canonical value can be a member of an [`RrSet`](crate::RrSet) and can be written
    /// back, never introduced. [`Provider::set_rrset`](crate::Provider::set_rrset) reads the
    /// rrset first. A non-canonical member of the requested set that the rrset at the provider
    /// holds, with exactly that text, is kept: the client does not parse, re-encode or
    /// normalize it, and the provider's record stays as it is. Where the API works with
    /// individual records, no request touches it; where a write carries the whole rrset, the
    /// record goes back as the provider returned it. A non-canonical member the provider does
    /// not hold is [`Error::InvalidInput`](crate::Error::InvalidInput) after that read and
    /// before any write. So a set that was listed can be written back with members added or
    /// removed, also after it was stored and deserialized, and a set with a non-canonical
    /// member cannot be copied to another name, zone or provider. Leaving the member out of
    /// the requested set removes the record like any other.
    pub fn is_canonical(&self) -> bool {
        self.canonical
    }

    /// Canonical data of text the caller built in canonical form and checked.
    pub(crate) fn canonical(text: String) -> RecordData {
        RecordData {
            text,
            canonical: true,
        }
    }

    /// Text kept as it is instead of in canonical form, trimmed of surrounding whitespace: text
    /// the strict parser refused, text a client chose not to parse, or a `raw` member of a
    /// deserialized set.
    pub(crate) fn non_canonical(text: &str) -> RecordData {
        RecordData {
            text: text.trim().to_owned(),
            canonical: false,
        }
    }

    /// Parses a value from a provider's answer: [`RecordData::parse`] (with `origin`,
    /// [`RecordData::parse_relative`]) in the provider reading, [`Reading::Provider`]. The one
    /// difference is that a closing quote ends its field whatever follows, so `"a""b"` is two
    /// strings and `alpn="h2"port=443` two parameters, as every release up to 0.2.3 read a
    /// provider's text. Every client parses provider text through this function, directly or
    /// through [`RecordData::from_provider`] and `TxtDialect`, and never through the strict
    /// reading, whose rule was decided for text an application passes in (design section 4.1).
    // Used by the clients only: unused in a build without a provider (design section 9.2).
    #[cfg_attr(not(feature = "all-providers"), allow(dead_code))]
    pub(crate) fn parse_provider(
        rtype: RecordType,
        text: &str,
        origin: Option<&DomainName>,
    ) -> Result<RecordData, RecordError> {
        Rdata::parse_text_as(rtype, text, origin, Reading::Provider)?.into_data()
    }

    /// Reads a value as a provider returned it (design section 4.9): the parser first, in the
    /// provider reading ([`RecordData::parse_provider`]), with `origin` for providers that spell
    /// names relative to the zone (`None`: names are absolute) and the client's reading rule
    /// for TXT; if that fails, the provider's text kept as non-canonical data, trimmed of
    /// surrounding whitespace. Never fails and never "fixes up" text the parser refuses.
    // Used by the clients with record-level operations (`crate::rrsets`) that read records as
    // text: unused when `__record_text` is enabled without a provider (design section 9.2).
    #[cfg(feature = "__record_text")]
    #[cfg_attr(not(feature = "all-providers"), allow(dead_code))]
    pub(crate) fn from_provider(
        rtype: RecordType,
        text: &str,
        origin: Option<&DomainName>,
        txt: super::txt::TxtDialect,
    ) -> RecordData {
        let parsed = if rtype == RecordType::TXT {
            txt.read(text)
                .ok_or(RecordError::NotCanonical)
                .and_then(|value| value.to_data())
        } else {
            RecordData::parse_provider(rtype, text, origin)
        };
        parsed.unwrap_or_else(|_| RecordData::non_canonical(text))
    }

    /// [`RecordData::from_provider`] in the kept reading of TXT ([`TxtBoundaries::Kept`]): a TXT
    /// value is the strings the provider's text spells (`TxtDialect::read_strings`); text that
    /// cannot be read so is non-canonical data. Every other type as `from_provider`.
    ///
    /// [`TxtBoundaries::Kept`]: crate::TxtBoundaries::Kept
    // The extension point of the clients that offer the kept reading (design section 2.4): used
    // by those of them that read provider text, unused in a build without any of them.
    #[cfg(feature = "__record_text")]
    #[cfg_attr(not(feature = "all-providers"), allow(dead_code))]
    pub(crate) fn from_provider_kept(
        rtype: RecordType,
        text: &str,
        origin: Option<&DomainName>,
        txt: super::txt::TxtDialect,
    ) -> RecordData {
        if rtype != RecordType::TXT {
            return RecordData::from_provider(rtype, text, origin, txt);
        }
        txt.read_strings(text)
            .and_then(|strings| strings.to_data().ok())
            .unwrap_or_else(|| RecordData::non_canonical(text))
    }

    /// Parses this value's text as `rtype` for a typed view; `NotCanonical` for raw text.
    pub(crate) fn rdata(&self, rtype: RecordType) -> Result<Rdata, RecordError> {
        if !self.canonical {
            return Err(RecordError::NotCanonical);
        }
        Rdata::parse_text(rtype, &self.text, None)
    }
}

impl fmt::Display for RecordData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for RecordData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.canonical {
            write!(f, "RecordData({:?})", self.text)
        } else {
            write!(f, "RecordData(raw {:?})", self.text)
        }
    }
}

impl serde::Serialize for RecordData {
    /// Canonical data as a string; non-canonical data as `{ "raw": text }`.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap as _;
        if self.canonical {
            serializer.serialize_str(&self.text)
        } else {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("raw", &self.text)?;
            map.end()
        }
    }
}

/// Which canonical form a type has (design section 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    A,
    Aaaa,
    Name,
    Mx,
    Srv,
    Txt,
    Caa,
    Tlsa,
    Sshfp,
    Ds,
    Svcb,
    Soa,
    Generic,
}

impl Kind {
    pub(crate) fn of(rtype: RecordType) -> Kind {
        if rtype.is_pseudo() {
            return Kind::Name;
        }
        match rtype {
            RecordType::A => Kind::A,
            RecordType::AAAA => Kind::Aaaa,
            RecordType::NS | RecordType::CNAME | RecordType::PTR | RecordType::DNAME => Kind::Name,
            RecordType::MX => Kind::Mx,
            RecordType::SRV => Kind::Srv,
            RecordType::TXT => Kind::Txt,
            RecordType::CAA => Kind::Caa,
            RecordType::TLSA => Kind::Tlsa,
            RecordType::SSHFP => Kind::Sshfp,
            RecordType::DS => Kind::Ds,
            RecordType::SVCB | RecordType::HTTPS => Kind::Svcb,
            RecordType::SOA => Kind::Soa,
            _ => Kind::Generic,
        }
    }
}

/// Parsed RDATA of one record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Name(TargetName),
    Mx(Mx),
    Srv(Srv),
    Txt(Txt),
    Caa(Caa),
    Tlsa(Tlsa),
    Sshfp(Sshfp),
    Ds(Ds),
    Svcb(Svcb),
    Soa(Soa),
    Generic(Vec<u8>),
}

/// Requires exactly `count` fields.
pub(crate) fn expect_fields(tokens: &[Token<'_>], count: usize) -> Result<(), RecordError> {
    if tokens.len() == count {
        Ok(())
    } else {
        Err(syntax(format!(
            "expected {count} fields, found {}",
            tokens.len()
        )))
    }
}

/// Requires at least `count` fields.
pub(crate) fn expect_min_fields(tokens: &[Token<'_>], count: usize) -> Result<(), RecordError> {
    if tokens.len() >= count {
        Ok(())
    } else {
        Err(syntax(format!(
            "expected at least {count} fields, found {}",
            tokens.len()
        )))
    }
}

/// The field at `index`, which the caller has checked exists.
pub(crate) fn field<'t, 'a>(
    tokens: &'t [Token<'a>],
    index: usize,
) -> Result<&'t Token<'a>, RecordError> {
    tokens
        .get(index)
        .ok_or_else(|| syntax(format!("field {} is missing", index + 1)))
}

/// A domain-name field. With `origin`, zone-file semantics; without, absolute and `@` refused.
pub(crate) fn parse_name(
    token: &Token<'_>,
    origin: Option<&DomainName>,
) -> Result<TargetName, RecordError> {
    let text = token.plain("a domain name")?;
    let name = match origin {
        Some(origin) => TargetName::from_relative(text, origin),
        None => TargetName::parse(text),
    };
    name.map_err(RecordError::Name)
}

impl Rdata {
    /// Parses presentation text for `rtype`, including the RFC 3597 generic form, in the strict
    /// reading: text an application passes in, and the crate's own canonical text.
    pub(crate) fn parse_text(
        rtype: RecordType,
        input: &str,
        origin: Option<&DomainName>,
    ) -> Result<Rdata, RecordError> {
        Rdata::parse_text_as(rtype, input, origin, Reading::Strict)
    }

    /// [`Rdata::parse_text`] in the given reading.
    fn parse_text_as(
        rtype: RecordType,
        input: &str,
        origin: Option<&DomainName>,
        reading: Reading,
    ) -> Result<Rdata, RecordError> {
        let kind = Kind::of(rtype);
        let tokens = text::tokenize(input, reading)?;
        if tokens.is_empty() {
            return Err(syntax("no data"));
        }
        if tokens
            .first()
            .is_some_and(|token| token.is_plain() && token.text == "\\#")
        {
            if rtype.is_pseudo() {
                return Err(syntax("pseudo-types have no generic form"));
            }
            let data = parse_generic(&tokens)?;
            return Rdata::decode_wire(kind, &data);
        }
        let tokens = tokens.as_slice();
        let rdata = match kind {
            Kind::A => {
                expect_fields(tokens, 1)?;
                let token = field(tokens, 0)?;
                let address = text::parse_ipv4(token.plain("an IPv4 address")?)
                    .ok_or_else(|| syntax("field 1: not an IPv4 address in dotted decimal"))?;
                Rdata::A(address)
            }
            Kind::Aaaa => {
                expect_fields(tokens, 1)?;
                let token = field(tokens, 0)?;
                let address = text::parse_ipv6(token.plain("an IPv6 address")?)
                    .ok_or_else(|| syntax("field 1: not an IPv6 address"))?;
                Rdata::Aaaa(address)
            }
            Kind::Name => {
                expect_fields(tokens, 1)?;
                Rdata::Name(parse_name(field(tokens, 0)?, origin)?)
            }
            Kind::Mx => Rdata::Mx(Mx::parse_tokens(tokens, origin)?),
            Kind::Srv => Rdata::Srv(Srv::parse_tokens(tokens, origin)?),
            Kind::Txt => Rdata::Txt(Txt::parse_tokens(tokens)?),
            Kind::Caa => Rdata::Caa(Caa::parse_tokens(tokens)?),
            Kind::Tlsa => Rdata::Tlsa(Tlsa::parse_tokens(tokens)?),
            Kind::Sshfp => {
                expect_min_fields(tokens, 3)?;
                let fingerprint =
                    text::decode_hex(tokens.get(2..).unwrap_or_default(), "fingerprint")?;
                Rdata::Sshfp(Sshfp {
                    algorithm: text::parse_u8(field(tokens, 0)?, "algorithm")?,
                    fingerprint_type: text::parse_u8(field(tokens, 1)?, "fingerprint type")?,
                    fingerprint,
                })
            }
            Kind::Ds => Rdata::Ds(Ds::parse_tokens(tokens)?),
            Kind::Svcb => Rdata::Svcb(Svcb::parse_tokens(tokens, origin)?),
            Kind::Soa => {
                expect_fields(tokens, 7)?;
                Rdata::Soa(Soa {
                    mname: parse_name(field(tokens, 0)?, origin)?,
                    rname: parse_name(field(tokens, 1)?, origin)?,
                    serial: text::parse_u32(field(tokens, 2)?, "serial")?,
                    refresh: text::parse_seconds(field(tokens, 3)?, "refresh")?,
                    retry: text::parse_seconds(field(tokens, 4)?, "retry")?,
                    expire: text::parse_seconds(field(tokens, 5)?, "expire")?,
                    minimum: text::parse_seconds(field(tokens, 6)?, "minimum")?,
                })
            }
            Kind::Generic => {
                return Err(syntax(
                    "a type without its own canonical form needs the generic form \\# <length> <hex>",
                ));
            }
        };
        rdata.normalize()
    }

    /// Decodes uncompressed wire-format RDATA.
    pub(crate) fn decode_wire(kind: Kind, data: &[u8]) -> Result<Rdata, RecordError> {
        let mut reader = Reader::new(data);
        let rdata = match kind {
            Kind::A => {
                let octets: [u8; 4] = reader
                    .bytes(4)?
                    .try_into()
                    .map_err(|_| syntax("an A record has 4 octets"))?;
                Rdata::A(Ipv4Addr::from(octets))
            }
            Kind::Aaaa => {
                let octets: [u8; 16] = reader
                    .bytes(16)?
                    .try_into()
                    .map_err(|_| syntax("an AAAA record has 16 octets"))?;
                Rdata::Aaaa(Ipv6Addr::from(octets))
            }
            Kind::Name => Rdata::Name(reader.name()?),
            Kind::Mx => Rdata::Mx(Mx::decode(&mut reader)?),
            Kind::Srv => Rdata::Srv(Srv::decode(&mut reader)?),
            Kind::Txt => Rdata::Txt(Txt::decode(&mut reader)?),
            Kind::Caa => Rdata::Caa(Caa::decode(&mut reader)?),
            Kind::Tlsa => Rdata::Tlsa(Tlsa::decode(&mut reader)?),
            Kind::Sshfp => {
                let algorithm = reader.u8()?;
                let fingerprint_type = reader.u8()?;
                let fingerprint = reader.rest().to_vec();
                if fingerprint.is_empty() {
                    return Err(syntax(
                        "an SSHFP record needs at least one fingerprint octet",
                    ));
                }
                Rdata::Sshfp(Sshfp {
                    algorithm,
                    fingerprint_type,
                    fingerprint,
                })
            }
            Kind::Ds => Rdata::Ds(Ds::decode(&mut reader)?),
            Kind::Svcb => Rdata::Svcb(Svcb::decode(&mut reader)?),
            Kind::Soa => Rdata::Soa(Soa {
                mname: reader.name()?,
                rname: reader.name()?,
                serial: reader.u32()?,
                refresh: reader.u32()?,
                retry: reader.u32()?,
                expire: reader.u32()?,
                minimum: reader.u32()?,
            }),
            Kind::Generic => Rdata::Generic(reader.rest().to_vec()),
        };
        reader.finish()?;
        rdata.normalize()
    }

    /// Brings typed values into canonical shape (SVCB parameter order and named keys, the CAA
    /// tag in lower case) and checks field values that text and wire parsing cannot produce.
    pub(crate) fn normalize(self) -> Result<Rdata, RecordError> {
        Ok(match self {
            Rdata::Svcb(svcb) => Rdata::Svcb(svcb.normalized()?),
            Rdata::Caa(caa) => Rdata::Caa(caa.normalized()),
            other => other,
        })
    }

    /// Encodes wire-format RDATA. Fails for field values without a valid encoding and for data
    /// over 65535 octets.
    pub(crate) fn encode_wire(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        match self {
            Rdata::A(address) => out.extend_from_slice(&address.octets()),
            Rdata::Aaaa(address) => out.extend_from_slice(&address.octets()),
            Rdata::Name(name) => out.extend_from_slice(name.wire()),
            Rdata::Mx(mx) => mx.encode(&mut out),
            Rdata::Srv(srv) => srv.encode(&mut out),
            Rdata::Txt(txt) => txt.encode(&mut out)?,
            Rdata::Caa(caa) => caa.encode(&mut out)?,
            Rdata::Tlsa(tlsa) => tlsa.encode(&mut out)?,
            Rdata::Sshfp(sshfp) => {
                if sshfp.fingerprint.is_empty() {
                    return Err(syntax(
                        "an SSHFP record needs at least one fingerprint octet",
                    ));
                }
                out.push(sshfp.algorithm);
                out.push(sshfp.fingerprint_type);
                out.extend_from_slice(&sshfp.fingerprint);
            }
            Rdata::Ds(ds) => ds.encode(&mut out)?,
            Rdata::Svcb(svcb) => svcb.encode(&mut out)?,
            Rdata::Soa(soa) => {
                out.extend_from_slice(soa.mname.wire());
                out.extend_from_slice(soa.rname.wire());
                for value in [soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum] {
                    out.extend_from_slice(&value.to_be_bytes());
                }
            }
            Rdata::Generic(data) => out.extend_from_slice(data),
        }
        if out.len() > MAX_RDATA {
            return Err(RecordError::TooLong);
        }
        Ok(out)
    }

    /// Writes the canonical text. Call only on normalized, encodable values.
    fn write_text(&self) -> String {
        let mut out = String::new();
        match self {
            Rdata::A(address) => out.push_str(&address.to_string()),
            Rdata::Aaaa(address) => out.push_str(&address.to_string()),
            Rdata::Name(name) => out.push_str(name.as_str()),
            Rdata::Mx(mx) => mx.write_text(&mut out),
            Rdata::Srv(srv) => srv.write_text(&mut out),
            Rdata::Txt(txt) => txt.write_text(&mut out),
            Rdata::Caa(caa) => caa.write_text(&mut out),
            Rdata::Tlsa(tlsa) => tlsa.write_text(&mut out),
            Rdata::Sshfp(sshfp) => {
                out.push_str(&format!("{} {} ", sshfp.algorithm, sshfp.fingerprint_type));
                text::hex_into(&mut out, &sshfp.fingerprint);
            }
            Rdata::Ds(ds) => ds.write_text(&mut out),
            Rdata::Svcb(svcb) => svcb.write_text(&mut out),
            Rdata::Soa(soa) => out.push_str(&format!(
                "{} {} {} {} {} {} {}",
                soa.mname, soa.rname, soa.serial, soa.refresh, soa.retry, soa.expire, soa.minimum
            )),
            Rdata::Generic(data) => {
                out.push_str(&format!("\\# {}", data.len()));
                if !data.is_empty() {
                    out.push(' ');
                    text::hex_into(&mut out, data);
                }
            }
        }
        out
    }

    /// Normalizes, validates and produces canonical `RecordData`.
    pub(crate) fn into_data(self) -> Result<RecordData, RecordError> {
        let rdata = self.normalize()?;
        rdata.encode_wire()?;
        Ok(RecordData {
            text: rdata.write_text(),
            canonical: true,
        })
    }
}

/// Parses the RFC 3597 generic form `\# <length> <hex>`; the first field has been checked.
pub(super) fn parse_generic(tokens: &[Token<'_>]) -> Result<Vec<u8>, RecordError> {
    expect_min_fields(tokens, 2)?;
    let length = text::parse_decimal(field(tokens, 1)?, "length", MAX_RDATA as u64)?;
    let data = text::decode_hex(tokens.get(2..).unwrap_or_default(), "generic data")?;
    if data.len() as u64 != length {
        return Err(syntax(
            "the length of the generic form does not match its data",
        ));
    }
    Ok(data)
}

#[cfg(test)]
#[cfg(feature = "__record_text")]
mod tests {
    use super::RecordData;
    use crate::name::DomainName;
    use crate::record::{RecordError, RecordType, TxtDialect};

    #[test]
    fn provider_text_falls_back_to_non_canonical() {
        let zone = DomainName::parse("example.org").unwrap();
        let a = RecordData::from_provider(RecordType::A, " 192.0.2.1 ", None, TxtDialect::Auto);
        assert!(a.is_canonical());
        assert_eq!(a.as_str(), "192.0.2.1");
        let cname =
            RecordData::from_provider(RecordType::CNAME, "www", Some(&zone), TxtDialect::Auto);
        assert_eq!(cname.as_str(), "www.example.org.");
        let odd =
            RecordData::from_provider(RecordType::A, " not an address ", None, TxtDialect::Auto);
        assert!(!odd.is_canonical());
        assert_eq!(odd.as_str(), "not an address");
        let raw = RecordData::from_provider(RecordType::TXT, "a b", None, TxtDialect::Raw);
        assert_eq!(raw.as_str(), "\"a b\"");
        let bad = RecordData::from_provider(RecordType::TXT, "a b", None, TxtDialect::Presentation);
        assert!(!bad.is_canonical());
        assert_eq!(bad.as_str(), "a b");
    }

    /// Text the parser refuses is kept as it was, never repaired: an MX without its preference
    /// is not given one, a CAA with an unknown flag spelling is not reinterpreted.
    #[test]
    fn provider_text_is_never_fixed_up() {
        for (rtype, text) in [
            (RecordType::MX, "mail.example.org."),
            (RecordType::CAA, "x issue \"ca.example.net\""),
            (RecordType::SRV, "0 0 0"),
            (RecordType::AAAA, "2001:db8::zz"),
            (RecordType::TXT, "\"open"),
            // Refused in both readings: a quoted string next to an unquoted one, and one
            // field too many.
            (RecordType::TXT, "\"ab\"c"),
            (RecordType::CAA, "0 issue \"ca.example.net\"\"x\""),
            (RecordType::CAA, "0 issue \"ca.example.net\"x"),
        ] {
            let data = RecordData::from_provider(rtype, text, None, TxtDialect::Auto);
            assert!(!data.is_canonical(), "{rtype} {text}");
            assert_eq!(data.as_str(), text, "{rtype}");
            assert!(data.to_wire(rtype).is_err());
        }
        // A spelling the parser accepts is normalized, not kept.
        let mx = RecordData::from_provider(
            RecordType::MX,
            "010  MAIL.Example.org",
            None,
            TxtDialect::Auto,
        );
        assert!(mx.is_canonical());
        assert_eq!(mx.as_str(), "10 mail.example.org.");
    }

    /// The rule that a closing quote ends its field is for text an application passes in. A
    /// provider's answer is read as every release up to 0.2.3 read it: the quote ends the
    /// field whatever follows, and what follows is the next field. Everything else the parser
    /// refuses, it refuses in both readings.
    #[test]
    fn a_provider_answer_is_not_held_to_the_closing_quote_rule() {
        let zone = DomainName::parse("example.org").unwrap();
        for (rtype, text, canonical) in [
            (RecordType::TXT, "\"ab\"\"c\"", "\"abc\""),
            (RecordType::TXT, "\"ab\" \"c\"\"d\"", "\"abcd\""),
            (
                RecordType::HTTPS,
                "1 . alpn=\"h2\"port=443",
                "1 . alpn=\"h2\" port=443",
            ),
            (
                RecordType::SVCB,
                "1 . key65280=\"a\"key65281=\"b\"",
                "1 . key65280=\"a\" key65281=\"b\"",
            ),
        ] {
            // The application's text: refused, naming the quote.
            for strict in [
                RecordData::parse(rtype, text),
                RecordData::parse_relative(rtype, text, &zone),
            ] {
                match strict {
                    Err(RecordError::Syntax { detail }) => assert!(
                        detail.starts_with("no whitespace after the closing quote"),
                        "{rtype} {text}: {detail}"
                    ),
                    other => panic!("{rtype} {text}: {other:?}"),
                }
            }
            // The provider's text: read, with and without an origin and through the dialects.
            for origin in [None, Some(&zone)] {
                let parsed = RecordData::parse_provider(rtype, text, origin).unwrap();
                assert_eq!(parsed.as_str(), canonical, "{rtype} {text}");
                for dialect in [TxtDialect::Auto, TxtDialect::Presentation] {
                    let data = RecordData::from_provider(rtype, text, origin, dialect);
                    assert!(data.is_canonical(), "{rtype} {text}");
                    assert_eq!(data.as_str(), canonical, "{rtype} {text}");
                }
            }
            // What the provider reading gives is canonical text, which the strict one reads.
            assert_eq!(
                RecordData::parse(rtype, canonical).unwrap().as_str(),
                canonical
            );
        }
        // Apart from that one rule the readings agree: what one refuses, the other refuses.
        for (rtype, text) in [
            (RecordType::TXT, "\"open"),
            (RecordType::TXT, "\"a\"b"),
            (RecordType::TXT, "a\"b\""),
            (RecordType::TXT, "\"a\" ; comment"),
            (RecordType::TXT, "( \"a\" )"),
            (RecordType::CAA, "0 issue \"ca.example.net\"x"),
            (RecordType::CAA, "0 issue \"ca.example.net\"\"x\""),
            (RecordType::MX, "10 \"mail.example.org.\""),
            (RecordType::HTTPS, "1 . alpn=h2\"h3\""),
        ] {
            assert!(RecordData::parse(rtype, text).is_err(), "{rtype} {text}");
            assert!(
                RecordData::parse_provider(rtype, text, None).is_err(),
                "{rtype} {text}"
            );
        }
    }
}
