//! The SOA of a zone as its zone settings: the SOA layer's backend (`crate::soa::SoaBackend`)
//! over `GET` and `PUT /v2/zones/{name}`.
//!
//! Neither API holds the SOA as an rrset a client can change: its fields are members of the zone
//! object. Sources (hard rule 3):
//!
//! - Gcore: the Gcore spec, `PUT /v2/zones/{name}` ("Update DNS zone and SOA record.", body
//!   `InputZone`) and `OutputZone`; Gcore's Go SDK (`gcore-dns-sdk-go`) declares the zone's
//!   `serial` with `omitempty`, so a `PUT` without it is one the provider's own client sends
//!   (the review of 0.5.0, N3);
//! - EdgeCenter: the EdgeCenter spec, `PUT /v2/zones/{name}` ("Changes the details of your DNS
//!   zone.", body `InputZone`) and `OutputZone`. The copy the client was written from marked
//!   `name` and `idn_name` required; the current `swagger-en.yaml` requires `name` only (the
//!   review of 0.5.0, N3). The client resends `idn_name` as read, which either copy accepts. The
//!   provider's
//!   knowledge base, <https://edgecenter.ru/knowledge-base/dns/dns-zones>: the values entered in
//!   the zone's settings "will be assigned to the SOA record".
//!
//! Both specifications name the members alike, and describe them in the terms of RFC 1035
//! section 3.3.13:
//!
//! | Member           | Description in the specs                                         | SOA field |
//! | ---------------- | ---------------------------------------------------------------- | --------- |
//! | `primary_server` | "primary master name server for zone" (Gcore), "Primary name server for the zone" (EdgeCenter) | MNAME |
//! | `contact`        | "email address of the administrator …" (Gcore), "Email address of the zone administrator" (EdgeCenter, example `support.edgecenter.online.`) | RNAME (Gcore, observed form only) |
//! | `serial`         | "Serial number for this zone or Timestamp of zone modification moment" | SERIAL |
//! | `refresh`        | "number of seconds after which secondary name servers should query the master for the SOA record" | REFRESH |
//! | `retry`          | "number of seconds after which secondary name servers should retry to request the serial number" | RETRY |
//! | `expiry`         | "number of seconds after which secondary name servers should stop answering request for this zone" | EXPIRE |
//! | `nx_ttl`         | "Time To Live of cache" (Gcore), "Time to live of negative cache" (EdgeCenter) | MINIMUM (RFC 2308 section 4); at Gcore also the SOA's TTL (observed) |
//!
//! What is not read or written, and why (design section 3.10), by the provider's [`SoaForm`]:
//!
//! - EdgeCenter ([`SoaForm::Documented`]): RNAME is not read: `contact` is called an e-mail
//!   address while EdgeCenter's example is a name, and which form the API takes and returns is
//!   not established, so the field is reported as `None` and not offered. The TTL of the SOA
//!   rrset: the object has no such member; reported as `None`.
//! - Gcore ([`SoaForm::GcoreObserved`]), as observed against the live API of Gcore on 2026-12-09
//!   in a throwaway zone that was never delegated (`POST /dns/v2/zones`, each change a `PUT` of
//!   the zone, read back with `GET` and asked of both assigned name servers about 20 s later):
//!   - a new zone was answered with `nx_ttl` 300, `refresh` 5400, `retry` 3600, `expiry` 1209600,
//!     `contact` an e-mail address of the provider's and its default `primary_server`, and
//!     served as `<zone>. 300 IN SOA <primary_server>. <contact with "@" as "."> <serial> 5400
//!     3600 1209600 300`: RNAME is `contact` with its `@` turned into a dot, and the TTL of the
//!     served SOA rrset is `nx_ttl`;
//!   - `nx_ttl` 600 and then 3600 were read back and served as MINIMUM and as the SOA's TTL
//!     together; 0 and 3900 were refused with `400` ("ttl of zone must be in range 1 to 3600
//!     seconds"). One member sets both, so MINIMUM and the TTL are changed only together, to
//!     one value from 1 to 3600 (`check_soa`): an update naming one alone would change the other
//!     unnamed;
//!   - `refresh`, `retry` and `expiry` changed one at a time were read back and served;
//!   - `refresh` 0 was answered `200` and read back and served as 5400, the default: refused
//!     before any request (`check_soa`); a value the provider silently replaces otherwise is
//!     found by the read after the write;
//!   - a changed `contact` (an e-mail address, or a name without the final dot) and a changed
//!     `primary_server` were refused with `400` ("contact editing is prohibited by the tariff",
//!     "primary NS editing is prohibited by the tariff") on the Free plan; a name with the final
//!     dot failed validation ("contact must be either fqdn or valid email address"); the form a
//!     plan that allows them stores and serves is not covered, so neither is offered;
//!   - the serial was set to the current Unix time by every `PUT` of the zone, a named serial
//!     (one above and one below the serial read) included, and by every rrset write: it is the
//!     provider's, and not offered;
//!   - a `PUT` with `name` and `refresh` alone set `retry` and `expiry` back to their defaults:
//!     a member a `PUT` leaves out is reset. Resending `primary_server` and `contact` unchanged
//!     was taken on the Free plan.
//!
//!   RNAME is read only from an e-mail address whose local part is one label of letters, digits
//!   and hyphens (the form observed); any other `contact` is reported as `None`, since how it is
//!   served is not established.
//!
//! The write sends the zone's input members as read, with the named fields changed: Gcore resets
//! a member a `PUT` omits (above), and at EdgeCenter whether it does is not documented, while
//! `enabled` defaults to true in both specs, so that omitting it could enable a disabled zone.
//! The serial is the exception the SOA layer makes: it is sent only when the update names it, so
//! that a serial the provider advanced since the read is never sent back. The write carries no
//! condition (neither spec has an ETag or a version), so it is a read-then-write under the lock
//! of the zone's name.
//!
//! EdgeCenter's `GET /v2/tarifflimits` says whether the plan lets the primary name server
//! (`can_edit_primary_ns`) and the contact (`can_edit_contact`) be edited (the EdgeCenter spec,
//! `RemainingLimitsForClientResponse`); the client does not consult it: a plan's refusal is the
//! provider's answer, and a silent default is found by the read after the write (design section
//! 3.10).

use serde_json::{Map, Value};

use crate::error::Error;
use crate::name::{DomainName, TargetName};
use crate::record::{RrsetTtl, SoaField, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::Written;
use super::{Core, SoaForm};

/// The member of MNAME.
const MNAME: &str = "primary_server";
/// The member of SERIAL.
const SERIAL: &str = "serial";
/// The member of REFRESH.
const REFRESH: &str = "refresh";
/// The member of RETRY.
const RETRY: &str = "retry";
/// The member of EXPIRE.
const EXPIRE: &str = "expiry";
/// The member of MINIMUM.
const MINIMUM: &str = "nx_ttl";
/// The member of RNAME (read at Gcore only).
const CONTACT: &str = "contact";

/// The range of `nx_ttl` Gcore takes. Observed against the live API of Gcore on 2026-12-09
/// (module documentation): 600 and 3600 taken; 0 and 3900 refused with `400`, "ttl of zone must
/// be in range 1 to 3600 seconds".
const GCORE_NX_TTL: std::ops::RangeInclusive<u32> = 1..=3600;

/// The SOA members of the zone object; a zone object with none of them holds no SOA the client
/// can read.
const SOA_MEMBERS: [&str; 7] = [MNAME, CONTACT, SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM];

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

/// A timer or the serial of the zone object: `None` where the member is absent or null; a
/// number outside 0 to 2^32 - 1 is `Error::Protocol` (both specs: `uint64`, which an SOA field
/// cannot hold).
fn number(object: &Map<String, Value>, member: &str) -> Result<Option<u32>, Error> {
    match object.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| protocol("a field of the zone's SOA is not a 32-bit number")),
    }
}

/// MNAME as `primary_server` holds it: a name, with the trailing dot in EdgeCenter's example
/// (`ns1.edgedns.online.`); one without it is taken as absolute. An empty member is not reported.
fn mname(object: &Map<String, Value>) -> Result<Option<TargetName>, Error> {
    match object.get(MNAME) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) => TargetName::parse(text)
            .map(Some)
            .map_err(|_| protocol("the zone's primary name server is not a name")),
        Some(_) => Err(protocol("the zone's primary name server is not a name")),
    }
}

/// RNAME as Gcore serves it for `contact`: an e-mail address `local@domain` whose local part is
/// one label of ASCII letters, digits and hyphens, as `local.domain.` (module documentation,
/// observed against the live API of Gcore on 2026-12-09). Any other `contact` is `None`: how it
/// is served is not established.
fn rname(object: &Map<String, Value>) -> Option<TargetName> {
    let Some(Value::String(contact)) = object.get(CONTACT) else {
        return None;
    };
    let (local, domain) = contact.split_once('@')?;
    let label = !local.is_empty()
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !label || domain.is_empty() || domain.ends_with('.') || domain.contains(['@', '\\']) {
        return None;
    }
    TargetName::parse(&format!("{local}.{domain}."))
        .ok()
        .filter(|name| !name.is_root())
}

/// The SOA fields of a zone object, as the provider's [`SoaForm`] reads them.
fn fields(form: SoaForm, object: &Map<String, Value>) -> Result<SoaFields, Error> {
    if !SOA_MEMBERS
        .iter()
        .any(|member| object.get(*member).is_some_and(|value| !value.is_null()))
    {
        return Err(protocol("the provider's zone holds no SOA fields"));
    }
    let minimum = number(object, MINIMUM)?;
    let (rname, ttl) = match form {
        SoaForm::Documented => (None, None),
        // `nx_ttl` is served as the SOA's TTL as well (module documentation). A value the
        // model cannot hold as a TTL (above 2^31 - 1) is not reported as one.
        SoaForm::GcoreObserved => (
            rname(object),
            minimum.and_then(|secs| RrsetTtl::from_secs(secs).ok()),
        ),
    };
    Ok(SoaFields {
        mname: mname(object)?,
        rname,
        serial: number(object, SERIAL)?,
        refresh: number(object, REFRESH)?,
        retry: number(object, RETRY)?,
        expire: number(object, EXPIRE)?,
        minimum,
        ttl,
    })
}

/// Gcore's checks of an update (module documentation): MINIMUM and the TTL only together, with
/// one value from 1 to 3600; no REFRESH of 0.
fn check_gcore(update: &SoaFields) -> Result<(), Error> {
    if update.refresh == Some(0) {
        return Err(invalid(
            "a REFRESH of 0 is replaced by the provider's default; it is not sent",
        ));
    }
    let ttl = update
        .ttl
        .and_then(RrsetTtl::explicit)
        .map(|ttl| ttl.as_secs());
    match (update.minimum, ttl) {
        (None, None) => Ok(()),
        (Some(minimum), Some(ttl)) if minimum == ttl => {
            if GCORE_NX_TTL.contains(&minimum) {
                Ok(())
            } else {
                Err(invalid(
                    "the provider takes the SOA MINIMUM and TTL from 1 to 3600 seconds",
                ))
            }
        }
        _ => Err(invalid(
            "the provider sets the SOA MINIMUM and the TTL of the SOA rrset from one value: an \
             update names both, with the same value",
        )),
    }
}

/// The body of the zone's `PUT`: the input members of `read` as read (the serial left out), with
/// the fields of `target` that `update` names, and the serial where `target` holds one.
fn body(
    input: &[&str],
    read: &Map<String, Value>,
    target: &SoaFields,
    update: &SoaFields,
) -> Map<String, Value> {
    let mut body: Map<String, Value> = read
        .iter()
        .filter(|(key, value)| {
            input.contains(&key.as_str()) && key.as_str() != SERIAL && !value.is_null()
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let mut set = |member: &str, value: Value| {
        body.insert(member.to_owned(), value);
    };
    for field in update.named() {
        match field {
            SoaField::Mname => {
                if let Some(name) = &target.mname {
                    set(MNAME, Value::from(name.as_str()));
                }
            }
            SoaField::Refresh => {
                if let Some(n) = target.refresh {
                    set(REFRESH, Value::from(n));
                }
            }
            SoaField::Retry => {
                if let Some(n) = target.retry {
                    set(RETRY, Value::from(n));
                }
            }
            SoaField::Expire => {
                if let Some(n) = target.expire {
                    set(EXPIRE, Value::from(n));
                }
            }
            SoaField::Minimum => {
                if let Some(n) = target.minimum {
                    set(MINIMUM, Value::from(n));
                }
            }
            // The serial below; RNAME and the TTL are never offered (module documentation),
            // and the layer refuses them before any request.
            SoaField::Serial | SoaField::Rname | SoaField::Ttl => {}
        }
    }
    if let Some(serial) = target.serial {
        set(SERIAL, Value::from(serial));
    }
    body
}

impl SoaBackend for Core {
    /// The zone object as read: what the write sends back.
    type SoaContext = Map<String, Value>;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, Map<String, Value>), Error> {
        let Some(object) = self.api.zone_object(zone).await? else {
            return Err(Error::zone_not_found(zone.clone()));
        };
        Ok((fields(self.flavor.soa, &object)?, object))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &Map<String, Value>,
        _current: &SoaFields,
        target: &SoaFields,
        update: &SoaFields,
    ) -> Result<(), Error> {
        let body = body(self.flavor.zone_input, context, target, update);
        match self.api.update_zone(zone, &body).await? {
            Written::Done => Ok(()),
            // The zone was removed after the read.
            Written::NotFound => Err(Error::zone_not_found(zone.clone())),
            Written::Refused(e) => Err(e),
        }
    }

    /// A primary name server the client would have to send with an escape, or the root: the
    /// shared content rules send no name with an escaped octet (Gcore refuses one as a target,
    /// `content.rs`) and no root target, and nothing establishes either here. At Gcore, also
    /// the observed rules of `check_gcore`.
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        if self.flavor.soa == SoaForm::GcoreObserved {
            check_gcore(update)?;
        }
        match &update.mname {
            Some(name) if name.is_root() => Err(invalid(
                "the primary name server of the SOA must not be the root name",
            )),
            Some(name) if name.as_str().contains('\\') => Err(invalid(
                "the provider's form of a primary name server with an escaped octet is not \
                 established",
            )),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::{body, check_gcore, fields};
    use crate::error::ErrorKind;
    use crate::name::TargetName;
    use crate::providers::gcore_shared::SoaForm;
    use crate::record::{RrsetTtl, SoaFields};

    const INPUT: &[&str] = &[
        "contact",
        "enabled",
        "expiry",
        "idn_name",
        "meta",
        "name",
        "nx_ttl",
        "primary_server",
        "refresh",
        "retry",
        "serial",
    ];

    fn object(value: Value) -> Map<String, Value> {
        let Value::Object(map) = value else {
            panic!("not an object")
        };
        map
    }

    #[test]
    fn the_zone_object_reads_as_soa_fields() {
        let zone = object(json!({
            "name": "example.org", "primary_server": "ns1.example.net.", "contact": "x",
            "serial": 7, "refresh": 5400, "retry": 3600, "expiry": 1_209_600, "nx_ttl": 600,
            "records": []
        }));
        let read = fields(SoaForm::Documented, &zone).unwrap();
        assert_eq!(
            read.mname,
            Some(TargetName::parse("ns1.example.net.").unwrap())
        );
        assert_eq!(read.rname, None);
        assert_eq!(read.serial, Some(7));
        assert_eq!(read.refresh, Some(5400));
        assert_eq!(read.retry, Some(3600));
        assert_eq!(read.expire, Some(1_209_600));
        assert_eq!(read.minimum, Some(600));
        assert_eq!(read.ttl, None);
        // A name without the trailing dot is absolute; absent and null members are not reported.
        let read = fields(
            SoaForm::Documented,
            &object(json!({"primary_server": "ns1.example.net", "serial": null,
            "nx_ttl": 60})),
        )
        .unwrap();
        assert_eq!(
            read.mname,
            Some(TargetName::parse("ns1.example.net.").unwrap())
        );
        assert_eq!((read.serial, read.refresh), (None, None));
        // No SOA member at all; a number an SOA field cannot hold; a name that is no name.
        for bad in [
            json!({"name": "example.org"}),
            json!({"serial": 4_294_967_296_u64}),
            json!({"refresh": -1}),
            json!({"primary_server": 7}),
        ] {
            assert_eq!(
                fields(SoaForm::Documented, &object(bad.clone()))
                    .unwrap_err()
                    .kind(),
                ErrorKind::Protocol,
                "{bad}"
            );
        }
    }

    /// Gcore's zone object (observed on 2026-12-09): RNAME from an e-mail `contact` of the
    /// observed form, the TTL from `nx_ttl`.
    #[test]
    fn gcore_reads_rname_and_the_ttl() {
        let zone = object(json!({
            "name": "example.org", "primary_server": "ns1.example.net", "contact":
            "support@example.net", "serial": 7, "refresh": 5400, "retry": 3600,
            "expiry": 1_209_600, "nx_ttl": 300
        }));
        let read = fields(SoaForm::GcoreObserved, &zone).unwrap();
        assert_eq!(
            read.rname,
            Some(TargetName::parse("support.example.net.").unwrap())
        );
        assert_eq!(read.minimum, Some(300));
        assert_eq!(read.ttl, Some(RrsetTtl::from_secs(300).unwrap()));
        // A form whose serving was not observed is not reported.
        for contact in [
            json!("first.last@example.net"),
            json!("a+b@example.net"),
            json!("hostmaster.example.net"),
            json!("hostmaster.example.net."),
            json!("@example.net"),
            json!("x@"),
            json!("x@example.net."),
            json!(7),
        ] {
            let mut zone = zone.clone();
            zone.insert("contact".into(), contact.clone());
            let read = fields(SoaForm::GcoreObserved, &zone).unwrap();
            assert_eq!(read.rname, None, "{contact}");
        }
        // An `nx_ttl` the model cannot hold as a TTL is MINIMUM and no TTL.
        let mut large = zone.clone();
        large.insert("nx_ttl".into(), json!(2_147_483_648_u32));
        let read = fields(SoaForm::GcoreObserved, &large).unwrap();
        assert_eq!((read.minimum, read.ttl), (Some(2_147_483_648), None));
    }

    #[test]
    fn gcore_checks_minimum_and_ttl_together_and_refresh_zero() {
        let ttl = |n| Some(RrsetTtl::from_secs(n).unwrap());
        let ok = [
            SoaFields {
                minimum: Some(600),
                ttl: ttl(600),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(1),
                ttl: ttl(1),
                refresh: Some(1),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(3600),
                ttl: ttl(3600),
                ..SoaFields::default()
            },
            SoaFields {
                retry: Some(0),
                ..SoaFields::default()
            },
        ];
        for update in ok {
            assert!(check_gcore(&update).is_ok(), "{update:?}");
        }
        let refused = [
            SoaFields {
                minimum: Some(600),
                ..SoaFields::default()
            },
            SoaFields {
                ttl: ttl(600),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(600),
                ttl: ttl(601),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(3601),
                ttl: ttl(3601),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(0),
                ttl: Some(RrsetTtl::ProviderDefault),
                ..SoaFields::default()
            },
            SoaFields {
                refresh: Some(0),
                ..SoaFields::default()
            },
        ];
        for update in refused {
            assert_eq!(
                check_gcore(&update).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{update:?}"
            );
        }
    }

    #[test]
    fn the_body_resends_the_input_members_and_the_named_fields() {
        let read = object(json!({
            "name": "example.org", "idn_name": "example.org", "enabled": false,
            "meta": {"webhook": "http://example.com/hook"}, "contact": "x",
            "primary_server": "ns1.example.net.", "serial": 7, "refresh": 5400, "retry": 3600,
            "expiry": 1_209_600, "nx_ttl": 600, "records": [], "delegated": true, "status": null
        }));
        let update = SoaFields {
            refresh: Some(7200),
            mname: Some(TargetName::parse("ns2.example.net.").unwrap()),
            ..SoaFields::default()
        };
        let target = SoaFields {
            refresh: Some(7200),
            mname: update.mname.clone(),
            ..SoaFields::default()
        };
        let sent = Value::Object(body(INPUT, &read, &target, &update));
        assert_eq!(
            sent,
            json!({
                "name": "example.org", "idn_name": "example.org", "enabled": false,
                "meta": {"webhook": "http://example.com/hook"}, "contact": "x",
                "primary_server": "ns2.example.net.", "refresh": 7200, "retry": 3600,
                "expiry": 1_209_600, "nx_ttl": 600
            })
        );
        // A named serial is sent; a member outside the flavor's input form never is.
        let update = SoaFields {
            serial: Some(8),
            ..SoaFields::default()
        };
        let sent = body(&["name", "serial"], &read, &update, &update);
        assert_eq!(
            Value::Object(sent),
            json!({"name": "example.org", "serial": 8})
        );
    }
}
