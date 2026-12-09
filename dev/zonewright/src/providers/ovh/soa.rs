//! The zone's SOA through its own endpoint: the SOA layer's backend (`crate::soa::SoaBackend`)
//! over `GET` and `PUT /domain/zone/{zone}/soa`.
//!
//! Source (hard rule 3): the API schema <https://eu.api.ovh.com/1.0/domain.json>, read on
//! 2026-12-09: `getDomainZoneSoa` ("Returns the SOA of the zone: primary server, administrator
//! email, serial, refresh, expire, TTL and negative-response TTL."), `editDomainZoneSoa`
//! ("Updates the SOA values of the zone.", body `domain.zone.Soa`), and the model
//! `domain.zone.Soa`, every member optional, writable and not null:
//!
//! | Member        | Type     | Description in the schema                                           | SOA field |
//! | ------------- | -------- | ------------------------------------------------------------------- | --------- |
//! | `server`      | `string` | "Primary authoritative server"                                      | MNAME     |
//! | `email`       | `string` | "Email address of the DNS Administrator"                            | not read  |
//! | `serial`      | `long`   | "… When editing zone files, you must increment the serial number"   | SERIAL    |
//! | `refresh`     | `long`   | "the interval in seconds between successful zone transfers …"       | REFRESH   |
//! | `expire`      | `long`   | "When a zone transfer fails, a countdown clock begins. …"           | EXPIRE    |
//! | `nxDomainTtl` | `long`   | "Non-Existent Domain TTL …"                                         | MINIMUM (RFC 2308 section 4) |
//! | `ttl`         | `long`   | "Time To Live in seconds"                                           | not read  |
//!
//! Not read or written, and why (design section 3.10): RETRY (the model has no member for it);
//! RNAME (`email` is an address, and how the API maps it to the record's name form is not
//! established); the TTL of the SOA rrset (`ttl` does not say whether it is the SOA record's TTL
//! or another one, such as the zone's default). These fields are reported as `None`.
//!
//! The write sends every member of the model as read, with the named fields changed; the serial
//! only where the update names it (the SOA layer's rule: a serial the provider advanced since
//! the read is never sent back). The primary server keeps the spelling read: with the trailing
//! dot where the API answered with one, without it otherwise (the API's form is not documented).
//! The write carries no condition (the schema has none), so it is a read-then-write under the
//! lock of the zone's name.
//!
//! Whether the SOA endpoint is staged like the record endpoints ("The change applies after the
//! zone is refreshed" is said of those) is not documented. The write is counted as a write of the
//! zone, and the zone is refreshed right after it, before the SOA is read again: the read after
//! the write then finds the published SOA whichever endpoint state it reports. Like every write
//! operation of the client, `update_soa` ends with a refresh too, which publishes whatever else
//! is staged in the zone, also changes of other writers (`client.rs`, "Staged changes and the
//! refresh").

use serde_json::{Map, Value};

use crate::error::Error;
use crate::name::{DomainName, TargetName};
use crate::record::{SoaField, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::Written;
use super::client::Ovh;

/// The member of MNAME.
const MNAME: &str = "server";
/// The member of SERIAL.
const SERIAL: &str = "serial";
/// The member of REFRESH.
const REFRESH: &str = "refresh";
/// The member of EXPIRE.
const EXPIRE: &str = "expire";
/// The member of MINIMUM.
const MINIMUM: &str = "nxDomainTtl";

/// The members of `domain.zone.Soa`: what a write sends back as read.
const MODEL: [&str; 7] = ["email", EXPIRE, MINIMUM, REFRESH, SERIAL, MNAME, "ttl"];

/// The members a read must hold one of: an answer with none is no SOA.
const SOA_MEMBERS: [&str; 5] = [MNAME, SERIAL, REFRESH, EXPIRE, MINIMUM];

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

/// A `long` member: `None` where absent or null; a number outside 0 to 2^32 - 1 is
/// `Error::Protocol` (no SOA field holds it).
fn number(soa: &Map<String, Value>, member: &str) -> Result<Option<u32>, Error> {
    match soa.get(member) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| protocol("a field of the zone's SOA is not a 32-bit number")),
    }
}

/// MNAME as `server` holds it: a name, taken as absolute with or without the trailing dot. An
/// empty member is not reported.
fn mname(soa: &Map<String, Value>) -> Result<Option<TargetName>, Error> {
    match soa.get(MNAME) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if text.is_empty() => Ok(None),
        Some(Value::String(text)) => TargetName::parse(text)
            .map(Some)
            .map_err(|_| protocol("the zone's primary server is not a name")),
        Some(_) => Err(protocol("the zone's primary server is not a name")),
    }
}

/// The SOA fields of an answer of `getDomainZoneSoa`.
fn fields(soa: &Map<String, Value>) -> Result<SoaFields, Error> {
    if !SOA_MEMBERS
        .iter()
        .any(|member| soa.get(*member).is_some_and(|value| !value.is_null()))
    {
        return Err(protocol("the provider's SOA holds none of its fields"));
    }
    Ok(SoaFields {
        mname: mname(soa)?,
        rname: None,
        serial: number(soa, SERIAL)?,
        refresh: number(soa, REFRESH)?,
        retry: None,
        expire: number(soa, EXPIRE)?,
        minimum: number(soa, MINIMUM)?,
        ttl: None,
    })
}

/// The body of the `PUT`: the members of the model as read (the serial left out), with the
/// fields `update` names set to those of `target`, and the serial where `target` holds one.
fn body(read: &Map<String, Value>, target: &SoaFields, update: &SoaFields) -> Map<String, Value> {
    let mut body: Map<String, Value> = read
        .iter()
        .filter(|(key, value)| {
            MODEL.contains(&key.as_str()) && key.as_str() != SERIAL && !value.is_null()
        })
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect();
    let dotted = read
        .get(MNAME)
        .and_then(Value::as_str)
        .is_some_and(|server| server.ends_with('.'));
    for field in update.named() {
        let (member, value) = match field {
            SoaField::Mname => match &target.mname {
                Some(name) => {
                    let text = name.as_str();
                    let text = if dotted {
                        text
                    } else {
                        text.strip_suffix('.').unwrap_or(text)
                    };
                    (MNAME, Value::from(text))
                }
                None => continue,
            },
            SoaField::Refresh => (REFRESH, target.refresh.map(Value::from).unwrap_or_default()),
            SoaField::Expire => (EXPIRE, target.expire.map(Value::from).unwrap_or_default()),
            SoaField::Minimum => (MINIMUM, target.minimum.map(Value::from).unwrap_or_default()),
            // The serial below; RETRY, RNAME and the TTL are never offered (module
            // documentation), and the layer refuses them before any request.
            SoaField::Serial | SoaField::Retry | SoaField::Rname | SoaField::Ttl => continue,
        };
        if !value.is_null() {
            body.insert(member.to_owned(), value);
        }
    }
    if let Some(serial) = target.serial {
        body.insert(SERIAL.to_owned(), Value::from(serial));
    }
    body
}

impl SoaBackend for Ovh {
    /// The SOA as read: what the write sends back.
    type SoaContext = Map<String, Value>;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, Map<String, Value>), Error> {
        let soa = self.api.soa(zone).await?;
        Ok((fields(&soa)?, soa))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        context: &Map<String, Value>,
        _current: &SoaFields,
        target: &SoaFields,
        update: &SoaFields,
    ) -> Result<(), Error> {
        let body = body(context, target, update);
        match self.api.update_soa(zone, &body).await? {
            Written::Done => {}
            Written::NotFound(refusal) => {
                return Err(self.api.zone_missing_or(zone, refusal).await);
            }
        }
        // The refresh before the read after the write (module documentation). Its failure
        // leaves the change stored and not published.
        self.api
            .refresh(zone)
            .await
            .map_err(|e| self.api.unpublished(e))
    }

    /// A primary server the client would have to send with an escape, or the root: the client
    /// sends no name with an escape (`records.rs`), and nothing establishes either here.
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        match &update.mname {
            Some(name) if name.is_root() => Err(invalid(
                "the primary server of the SOA must not be the root name",
            )),
            Some(name) if name.as_str().contains('\\') => Err(invalid(
                "the provider's form of a primary server with an escaped octet is not established",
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

    fn object(value: Value) -> Map<String, Value> {
        let Value::Object(map) = value else {
            panic!("not an object")
        };
        map
    }

    #[test]
    fn the_soa_reads_as_fields() {
        let soa = object(json!({
            "server": "dns1.example.net.", "email": "admin@example.org", "serial": 7,
            "refresh": 86400, "expire": 3_600_000, "nxDomainTtl": 86400, "ttl": 86400
        }));
        assert_eq!(
            fields(&soa).unwrap(),
            SoaFields {
                mname: Some(TargetName::parse("dns1.example.net.").unwrap()),
                serial: Some(7),
                refresh: Some(86400),
                expire: Some(3_600_000),
                minimum: Some(86400),
                ..SoaFields::default()
            }
        );
        for bad in [
            json!({"email": "admin@example.org", "ttl": 3600}),
            json!({"serial": -1}),
            json!({"refresh": 4_294_967_296_u64}),
            json!({"server": ["dns1.example.net"]}),
        ] {
            assert_eq!(
                fields(&object(bad.clone())).unwrap_err().kind(),
                ErrorKind::Protocol,
                "{bad}"
            );
        }
    }

    #[test]
    fn the_body_resends_the_model_and_keeps_the_spelling_of_the_server() {
        let read = object(json!({
            "server": "dns1.example.net", "email": "admin@example.org", "serial": 7,
            "refresh": 86400, "expire": 3_600_000, "nxDomainTtl": 86400, "ttl": 86400,
            "unknown": true
        }));
        let update = SoaFields {
            mname: Some(TargetName::parse("dns2.example.net.").unwrap()),
            minimum: Some(300),
            ..SoaFields::default()
        };
        assert_eq!(
            Value::Object(body(&read, &update, &update)),
            json!({
                "server": "dns2.example.net", "email": "admin@example.org", "refresh": 86400,
                "expire": 3_600_000, "nxDomainTtl": 300, "ttl": 86400
            })
        );
        let mut dotted = read.clone();
        dotted.insert("server".into(), json!("dns1.example.net."));
        let update = SoaFields {
            mname: Some(TargetName::parse("dns2.example.net").unwrap()),
            serial: Some(8),
            ..SoaFields::default()
        };
        let sent = body(&dotted, &update, &update);
        assert_eq!(sent["server"], json!("dns2.example.net."));
        assert_eq!(sent["serial"], json!(8));
    }
}
