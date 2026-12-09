//! The SOA as fields of the zone: the SOA layer's backend (`crate::soa::SoaBackend`) over
//! `GET` and `PUT /v2/dns/{DnsUuid}`.
//!
//! Source (hard rule 3): the OpenAPI (`api.rs` names it), read on 2026-12-09. The zone
//! (`Dns_Get`) carries the SOA as members, each described in the terms of RFC 1035 section
//! 3.3.13:
//!
//! | Member            | Schema (description, example)                                           | SOA field |
//! | ----------------- | ----------------------------------------------------------------------- | --------- |
//! | `soa_primary_dns` | string, "Первичный DNS-сервер", `ns1.mcs.mail.ru`                       | MNAME     |
//! | `soa_admin_email` | string, "Почта администратора зоны", `admin@dns.mail.ru`                | RNAME     |
//! | `soa_serial`      | integer, "Номер версии DNS-зоны"                                        | SERIAL    |
//! | `soa_refresh`     | integer, 60 to 2147483648                                               | REFRESH   |
//! | `soa_retry`       | integer, 60 to 2147483648, "less than `soa_refresh`"                    | RETRY     |
//! | `soa_expire`      | integer, 60 to 2147483648                                               | EXPIRE    |
//! | `soa_ttl`         | integer, 60 to 2147483648, "Время жизни кеша при отрицательном ответе"  | MINIMUM (RFC 2308 section 4) |
//!
//! The update (`Dns_Update`) has one member, `soa_admin_email`: RNAME is the one field
//! `update_soa` changes, and the request carries nothing else, so no other field can be reset
//! by it. The write carries no condition, so it is a read-then-write under the lock of the
//! zone's name. The TTL of the SOA rrset is not a member and is reported as `None`.
//!
//! RNAME and the address (design section 3.10): the first label of RNAME is the local part and
//! the rest the domain (RFC 1035 section 8: `hostmaster.example.org.` is
//! `hostmaster@example.org`; a dot inside the local part is an escaped dot of the label,
//! `first\.last.example.org.`). The address is sent without a trailing dot, as the schema's
//! example spells it, and read with or without one (the example of the listing's filter
//! parameter has one, `admin@dns.mail.ru.`). An RNAME whose local part holds an octet other than
//! a letter, a digit, `-`, `_`, `+` or `.`, whose domain holds a label with an octet other than a
//! letter, a digit or `-` (the host-name rule of RFC 1123 section 2.1, which the schema's
//! examples follow), or that has no domain, is refused before any request: how the API takes
//! other characters is not established, and an address such as `admin@ex@ample.org` could not be
//! read back as the RNAME it was sent for. An address read that does not map is
//! reported as `None`. The OpenAPI bounds the address at 5 to 255 characters (the parameter
//! `soa_admin_email` of the zone listing); a longer or shorter one is refused before any request.

use serde_json::{Map, Value};

use crate::error::Error;
use crate::http::Attempt;
use crate::name::{DomainName, TargetName};
use crate::record::SoaFields;
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::Written;
use super::client::VkCloud;

/// The bounds of the address's length (module documentation).
const EMAIL_LEN: std::ops::RangeInclusive<usize> = 5..=255;

/// The SOA members a zone must hold one of: an answer with none is no SOA.
const SOA_MEMBERS: [&str; 7] = [
    "soa_primary_dns",
    "soa_admin_email",
    "soa_serial",
    "soa_refresh",
    "soa_retry",
    "soa_expire",
    "soa_ttl",
];

fn protocol(text: &'static str) -> Error {
    Error::Protocol {
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

fn invalid(text: &'static str) -> Error {
    Error::InvalidInput {
        detail: Detail::constant(text),
        code: None,
        maybe_applied: false,
    }
}

/// An octet a local part may hold here (module documentation).
fn local_octet(octet: u8) -> bool {
    octet.is_ascii_alphanumeric() || matches!(octet, b'-' | b'_' | b'+' | b'.')
}

/// An octet a domain label of the address may hold here (module documentation).
fn domain_octet(octet: u8) -> bool {
    octet.is_ascii_alphanumeric() || octet == b'-'
}

/// The address of `rname`: the first label as the local part, the other labels as the domain,
/// without the trailing dot; `None` where the mapping is not established (module
/// documentation).
pub(super) fn email(rname: &TargetName) -> Option<String> {
    let mut labels = Vec::new();
    let mut wire = rname.wire();
    while let [len, rest @ ..] = wire {
        let len = usize::from(*len);
        if len == 0 {
            break;
        }
        labels.push(rest.get(..len)?);
        wire = rest.get(len..)?;
    }
    let (local, domain) = labels.split_first()?;
    if domain.is_empty() || !local.iter().all(|octet| local_octet(*octet)) {
        return None;
    }
    // Host-name labels only (module documentation): a label with a dot inside could not be
    // told apart from two labels, and one with `@` would make a second `@` in the address.
    if !domain
        .iter()
        .all(|label| label.iter().all(|octet| domain_octet(*octet)))
    {
        return None;
    }
    let domain: Vec<&str> = domain
        .iter()
        .map(|label| std::str::from_utf8(label).ok())
        .collect::<Option<_>>()?;
    Some(format!(
        "{}@{}",
        std::str::from_utf8(local).ok()?,
        domain.join(".")
    ))
}

/// RNAME of an address: the local part as the first label, its dots escaped; `None` where the
/// address does not map (module documentation).
pub(super) fn rname(address: &str) -> Option<TargetName> {
    let address = address.strip_suffix('.').unwrap_or(address);
    let (local, domain) = address.rsplit_once('@')?;
    if local.is_empty() || domain.is_empty() || !local.bytes().all(local_octet) {
        return None;
    }
    let name = TargetName::parse(&format!("{}.{domain}.", local.replace('.', "\\.")))
        .ok()
        .filter(|name| !name.is_root())?;
    // The address it maps back to is the one read, up to case (names are case-insensitive).
    email(&name)
        .filter(|back| back.eq_ignore_ascii_case(address))
        .map(|_| name)
}

/// A number member: `None` where absent or null; one outside 0 to 2^32 - 1 is `Error::Protocol`
/// (no SOA field holds it).
fn number(zone: &Map<String, Value>, member: &str) -> Result<Option<u32>, Error> {
    match zone.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| protocol("a field of the zone's SOA is not a 32-bit number")),
    }
}

/// A string member, `None` where absent, null or empty; another JSON type is `Error::Protocol`.
fn text<'a>(zone: &'a Map<String, Value>, member: &str) -> Result<Option<&'a str>, Error> {
    match zone.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => Err(protocol("a name field of the zone's SOA is not a string")),
    }
}

/// The SOA fields of a zone as `GET /v2/dns/{DnsUuid}` returns it.
fn fields(zone: &Map<String, Value>) -> Result<SoaFields, Error> {
    if !SOA_MEMBERS
        .iter()
        .any(|member| zone.get(*member).is_some_and(|value| !value.is_null()))
    {
        return Err(protocol("the provider's zone holds no SOA fields"));
    }
    let mname = text(zone, "soa_primary_dns")?
        .map(|name| {
            TargetName::parse(name).map_err(|_| protocol("the zone's primary DNS is not a name"))
        })
        .transpose()?;
    Ok(SoaFields {
        mname,
        rname: text(zone, "soa_admin_email")?.and_then(rname),
        serial: number(zone, "soa_serial")?,
        refresh: number(zone, "soa_refresh")?,
        retry: number(zone, "soa_retry")?,
        expire: number(zone, "soa_expire")?,
        minimum: number(zone, "soa_ttl")?,
        ttl: None,
    })
}

impl SoaBackend for VkCloud {
    /// The zone's identifier, as the read used it.
    type SoaContext = String;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, String), Error> {
        let (id, found) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| async move {
                    Ok(match self.api.zone(&id.id).await? {
                        Some(found) => Attempt::Done(found),
                        None => Attempt::Stale,
                    })
                },
            )
            .await?;
        Ok((fields(&found)?, id.id))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &String,
        _current: &SoaFields,
        target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        // `check_soa` has made sure that an RNAME maps; the layer names nothing else here.
        let Some(address) = target.rname.as_ref().and_then(email) else {
            return Err(invalid("the update names no administrator address"));
        };
        match self.api.update_admin_email(context, &address).await? {
            Written::Done => Ok(()),
            // The zone the read found was removed meanwhile.
            Written::NotFound => {
                self.zones.forget(zone);
                Err(Error::zone_not_found(zone.clone()))
            }
            Written::Refused(e) => Err(e),
        }
    }

    /// An RNAME that does not map to an address (module documentation) or whose address is
    /// outside the documented length.
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        let Some(rname) = &update.rname else {
            return Ok(());
        };
        match email(rname) {
            None => Err(invalid(
                "the provider takes RNAME as an e-mail address; this name does not map to one \
                 (a local part of letters, digits, '-', '_', '+' and '.', and a domain of \
                 letters, digits and '-' in each label)",
            )),
            Some(address) if !EMAIL_LEN.contains(&address.len()) => Err(invalid(
                "the provider's administrator address has 5 to 255 characters",
            )),
            Some(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::{email, fields, rname};
    use crate::error::ErrorKind;
    use crate::name::TargetName;
    use crate::record::SoaFields;

    fn name(text: &str) -> TargetName {
        TargetName::parse(text).unwrap()
    }

    #[test]
    fn rname_and_the_address_map_both_ways() {
        for (rname_text, address) in [
            ("admin.dns.example.net.", "admin@dns.example.net"),
            ("first\\.last.example.org.", "first.last@example.org"),
            ("a+b_c-d.example.org.", "a+b_c-d@example.org"),
        ] {
            assert_eq!(email(&name(rname_text)).as_deref(), Some(address));
            assert_eq!(rname(address), Some(name(rname_text)));
        }
        // The trailing dot of the filter's example, and upper case, read the same.
        assert_eq!(
            rname("Admin@DNS.example.net."),
            Some(name("admin.dns.example.net."))
        );
        // Not established: a single label, an octet outside the set, no local part.
        for bad in [
            "hostmaster.",
            "we\\032ird.example.org.",
            "a\\@b.example.org.",
            // A domain label outside the host-name rule: `admin@ex@ample.org` would be sent.
            "admin.ex\\@ample.org.",
            "admin.ex_ample.org.",
            "admin.ex\\032ample.org.",
        ] {
            assert_eq!(email(&name(bad)), None, "{bad}");
        }
        for bad in ["no-at.example.org", "@example.org", "a@", "a b@example.org"] {
            assert_eq!(rname(bad), None, "{bad}");
        }
    }

    fn object(value: Value) -> Map<String, Value> {
        let Value::Object(map) = value else {
            panic!("not an object")
        };
        map
    }

    #[test]
    fn the_zone_reads_as_soa_fields() {
        let zone = object(json!({
            "DnsUuid": "id", "zone": "example.org", "soa_primary_dns": "ns1.example.net",
            "soa_admin_email": "admin@example.org", "soa_serial": 3, "soa_refresh": 86400,
            "soa_retry": 7200, "soa_expire": 3_600_000, "soa_ttl": 86400, "status": "active"
        }));
        assert_eq!(
            fields(&zone).unwrap(),
            SoaFields {
                mname: Some(name("ns1.example.net.")),
                rname: Some(name("admin.example.org.")),
                serial: Some(3),
                refresh: Some(86400),
                retry: Some(7200),
                expire: Some(3_600_000),
                minimum: Some(86400),
                ttl: None,
            }
        );
        // An address that does not map is not reported.
        let odd = object(json!({"soa_admin_email": "not an address", "soa_serial": 1}));
        assert_eq!(fields(&odd).unwrap().rname, None);
        for bad in [
            json!({"zone": "example.org"}),
            json!({"soa_serial": 9_223_372_036_854_775_807_i64}),
            json!({"soa_primary_dns": 1}),
        ] {
            assert_eq!(
                fields(&object(bad.clone())).unwrap_err().kind(),
                ErrorKind::Protocol,
                "{bad}"
            );
        }
    }
}
