//! The SOA of a zone as its zone settings: the SOA layer's backend (`crate::soa::SoaBackend`)
//! over `GET` and `PUT /v2/zones/{name}`.
//!
//! Neither API holds the SOA as an rrset a client can change: its fields are members of the zone
//! object. Sources (hard rule 3):
//!
//! - Gcore: the Gcore spec, `PUT /v2/zones/{name}` ("Update DNS zone and SOA record.", body
//!   `InputZone`) and `OutputZone`;
//! - EdgeCenter: the EdgeCenter spec, `PUT /v2/zones/{name}` ("Changes the details of your DNS
//!   zone.", body `InputZone`, `name` and `idn_name` required) and `OutputZone`; the provider's
//!   knowledge base, <https://edgecenter.ru/knowledge-base/dns/dns-zones>: the values entered in
//!   the zone's settings "will be assigned to the SOA record".
//!
//! Both specifications name the members alike, and describe them in the terms of RFC 1035
//! section 3.3.13:
//!
//! | Member           | Description in the specs                                         | SOA field |
//! | ---------------- | ---------------------------------------------------------------- | --------- |
//! | `primary_server` | "primary master name server for zone" (Gcore), "Primary name server for the zone" (EdgeCenter) | MNAME |
//! | `contact`        | "email address of the administrator …" (Gcore), "Email address of the zone administrator" (EdgeCenter, example `support.edgecenter.online.`) | not read |
//! | `serial`         | "Serial number for this zone or Timestamp of zone modification moment" | SERIAL |
//! | `refresh`        | "number of seconds after which secondary name servers should query the master for the SOA record" | REFRESH |
//! | `retry`          | "number of seconds after which secondary name servers should retry to request the serial number" | RETRY |
//! | `expiry`         | "number of seconds after which secondary name servers should stop answering request for this zone" | EXPIRE |
//! | `nx_ttl`         | "Time To Live of cache" (Gcore), "Time to live of negative cache" (EdgeCenter) | MINIMUM (RFC 2308 section 4) |
//!
//! What is not read or written, and why (design section 3.10):
//!
//! - RNAME: `contact` is called an e-mail address while EdgeCenter's example is a name; which
//!   form the API takes and returns is not established, so the field is reported as `None` and
//!   not offered.
//! - The TTL of the SOA rrset: neither object has such a member; reported as `None`.
//!
//! The write sends the zone's input members as read, with the named fields changed: whether a
//! `PUT` resets a member it omits is not documented, and `enabled` defaults to true in both
//! specs, so that omitting it could enable a disabled zone. The serial is the exception the SOA
//! layer makes: it is sent only when the update names it, so that a serial the provider advanced
//! since the read is never sent back. The write carries no condition (neither spec has an ETag or
//! a version), so it is a read-then-write under the lock of the zone's name.
//!
//! EdgeCenter's `GET /v2/tarifflimits` says whether the plan lets the primary name server
//! (`can_edit_primary_ns`) and the contact (`can_edit_contact`) be edited (the EdgeCenter spec,
//! `RemainingLimitsForClientResponse`); the client does not consult it: a plan's refusal is the
//! provider's answer, and a silent default is found by the read after the write (design section
//! 3.10).

use serde_json::{Map, Value};

use crate::error::Error;
use crate::name::{DomainName, TargetName};
use crate::record::{SoaField, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::Core;
use super::api::Written;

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

/// The SOA members of the zone object; a zone object with none of them holds no SOA the client
/// can read.
const SOA_MEMBERS: [&str; 7] = [MNAME, "contact", SERIAL, REFRESH, RETRY, EXPIRE, MINIMUM];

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

/// The SOA fields of a zone object.
fn fields(object: &Map<String, Value>) -> Result<SoaFields, Error> {
    if !SOA_MEMBERS
        .iter()
        .any(|member| object.get(*member).is_some_and(|value| !value.is_null()))
    {
        return Err(protocol("the provider's zone holds no SOA fields"));
    }
    Ok(SoaFields {
        mname: mname(object)?,
        rname: None,
        serial: number(object, SERIAL)?,
        refresh: number(object, REFRESH)?,
        retry: number(object, RETRY)?,
        expire: number(object, EXPIRE)?,
        minimum: number(object, MINIMUM)?,
        ttl: None,
    })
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
        Ok((fields(&object)?, object))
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
    /// `content.rs`) and no root target, and nothing establishes either here.
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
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

    use super::{body, fields};
    use crate::error::ErrorKind;
    use crate::name::TargetName;
    use crate::record::SoaFields;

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
        let read = fields(&zone).unwrap();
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
        let read = fields(&object(
            json!({"primary_server": "ns1.example.net", "serial": null,
            "nx_ttl": 60}),
        ))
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
                fields(&object(bad.clone())).unwrap_err().kind(),
                ErrorKind::Protocol,
                "{bad}"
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
