//! The SOA of a domain: the SOA layer's backend (`crate::soa::SoaBackend`) over the domain's SOA
//! record and its zone file.
//!
//! # Sources
//!
//! The API's record type table (<https://docs.digitalocean.com/reference/api/reference/domain-records/>):
//! SOA "Can only have ttl changed, cannot be deleted". The domain's answer
//! (`GET /v2/domains/{domain_name}`) carries `zone_file`, "the zone file for the selected
//! domain" (the reference, Domains).
//!
//! Observed against the live API of DigitalOcean on 2026-12-09 in a throwaway domain that was
//! never delegated (`POST /v2/domains`, then each change read back by record and by zone file,
//! and asked of the three assigned name servers about 15 s later):
//!
//! - the record listing holds the SOA as `{"type":"SOA","name":"@","data":"1800","ttl":1800}`;
//!   the zone file holds `$TTL 1800` and
//!   `<domain>. IN SOA <primary name server>. hostmaster.<domain>. <serial> 10800 3600 604800 1800`
//!   on one line;
//! - `PUT {"type":"SOA","ttl":3600}` and `PATCH {"ttl":7200}` of the SOA record were each
//!   answered `200`, and set three things at once: the record's `ttl` (and its `data`, which
//!   mirrors it), the SOA's MINIMUM and the zone file's `$TTL`; the name servers then served
//!   `<domain>. 7200 IN SOA … 0 10800 3600 604800 7200`, the SOA rrset's TTL and MINIMUM both the
//!   value sent. The servers did not agree at once: within a minute or two;
//! - `PATCH {"ttl":30}` was refused with `422`, "TTL for SOA must be at least 300 seconds"; an
//!   upper bound was not probed;
//! - `PATCH {"data":"3600"}` and `PATCH` of `data` with a whole SOA (another RNAME, serial and
//!   MINIMUM) were answered `200` and changed nothing (`data` stayed the TTL);
//! - `DELETE` of the SOA record was refused with `422`, "SOA records are not eligible for
//!   deletion";
//! - the zone file's serial moved with every change of the domain (an A record created below the
//!   apex moved it too), while the name servers served the SOA with serial 0, for the throwaway
//!   domain and for the delegated test domain alike.
//!
//! # What is read and written
//!
//! `get_soa`: the TTL from the SOA record's `ttl`; MNAME, RNAME, REFRESH, RETRY, EXPIRE and
//! MINIMUM from the SOA line of the zone file (a zone file without such a line, as the answer
//! to the domain's create held, reports them as `None`). The serial is not reported: the zone
//! file's serial is never served, and the servers serve 0 (above); a serial that no server
//! serves would mislead a caller that compares it with the inspector's answer.
//!
//! `update_soa`: MINIMUM and the TTL of the SOA rrset, only together and with one value of at
//! least 300 (`check_soa`), by `PATCH` of the SOA record's `ttl`. The one writable member sets
//! both, so an update naming one alone would change the other unnamed; it is refused before any
//! request. The same `PATCH` sets the zone file's `$TTL`, the TTL a record written without one
//! would get; every record the API lists carries a TTL of its own, and the client always sends
//! one, so no record the API shows follows it (whether one ever does is not covered). Nothing
//! else of the SOA can be written: a `data` change is answered `200` and ignored (above), which
//! the read after the write would report as not taken.
//!
//! The write carries no condition on what was read; it is a read-then-write under the lock of
//! the zone's name.

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RecordData, RecordType, RrsetTtl, Soa, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::{Extra, RecordPatch, Written, normalize_name};
use super::client::DigitalOcean;

/// The smallest TTL of the SOA record the API takes. Observed against the live API of
/// DigitalOcean on 2026-12-09 (module documentation): 30 refused with `422`, "TTL for SOA must
/// be at least 300 seconds".
const SOA_TTL_MIN: u32 = 300;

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

/// The SOA of the zone file's SOA line for `zone`: the owner `<zone>.` (any letter case) or `@`,
/// an optional TTL and class, `SOA` and the seven fields on the same line. `None` where the
/// zone file has no such line, or the line does not read as SOA data.
fn zone_file_soa(zone_file: &str, zone: &DomainName) -> Option<Soa> {
    for line in zone_file.lines() {
        // A comment runs from `;` to the end of the line; an SOA line holds no quoted text.
        let line = line.split(';').next().unwrap_or_default();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(position) = tokens.iter().position(|t| t.eq_ignore_ascii_case("SOA")) else {
            continue;
        };
        let owner = tokens.first().copied().unwrap_or_default();
        let at_zone = owner == "@"
            || DomainName::parse(owner)
                .ok()
                .is_some_and(|name| &name == zone);
        if !at_zone {
            continue;
        }
        let fields = tokens.get(position + 1..)?;
        if fields.len() != 7 {
            return None;
        }
        let data = RecordData::parse(RecordType::SOA, &fields.join(" ")).ok()?;
        return Soa::from_data(&data).ok();
    }
    None
}

/// The fields `get_soa` reports for the SOA record's `ttl` and the zone file (module
/// documentation).
fn fields(ttl: Option<u32>, zone_file: &str, zone: &DomainName) -> SoaFields {
    let ttl = ttl.and_then(|secs| RrsetTtl::from_secs(secs).ok());
    match zone_file_soa(zone_file, zone) {
        Some(soa) => SoaFields {
            mname: Some(soa.mname),
            rname: Some(soa.rname),
            // Never served (module documentation).
            serial: None,
            refresh: Some(soa.refresh),
            retry: Some(soa.retry),
            expire: Some(soa.expire),
            minimum: Some(soa.minimum),
            ttl,
        },
        None => SoaFields {
            ttl,
            ..SoaFields::default()
        },
    }
}

/// MINIMUM and the TTL only together, with one value of at least 300 (module documentation).
fn check(update: &SoaFields) -> Result<(), Error> {
    let ttl = update
        .ttl
        .and_then(RrsetTtl::explicit)
        .map(|ttl| ttl.as_secs());
    match (update.minimum, ttl) {
        (Some(minimum), Some(ttl)) if minimum == ttl => {
            if minimum >= SOA_TTL_MIN {
                Ok(())
            } else {
                Err(invalid(
                    "the provider takes the SOA MINIMUM and TTL from 300 seconds",
                ))
            }
        }
        _ => Err(invalid(
            "the provider sets the SOA MINIMUM and the TTL of the SOA rrset from one value: an \
             update names both, with the same value",
        )),
    }
}

impl SoaBackend for DigitalOcean {
    /// The identifier of the SOA record.
    type SoaContext = u64;

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, u64), Error> {
        let mut found = self
            .api
            .records(zone, zone, "SOA")
            .await?
            .into_iter()
            .filter(|record| {
                record.rtype == "SOA"
                    && record
                        .name
                        .as_deref()
                        .and_then(|stated| normalize_name(stated, zone))
                        .as_ref()
                        == Some(zone)
            });
        let (Some(record), None) = (found.next(), found.next()) else {
            return Err(protocol(
                "the provider did not list exactly one SOA record for the domain",
            ));
        };
        let Some(zone_file) = self.api.zone_file(zone).await? else {
            return Err(Error::zone_not_found(zone.clone()));
        };
        Ok((fields(record.ttl, &zone_file, zone), record.id))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        id: &u64,
        _current: &SoaFields,
        target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        // `check_soa` has made sure that the update names the TTL and MINIMUM, equal.
        let Some(ttl) = target.ttl.and_then(RrsetTtl::explicit) else {
            return Err(invalid("the SOA update names no TTL"));
        };
        // The probe of 2026-12-09 sent `PUT` with `type` and `PATCH` without it; this `PATCH`
        // with `type` was not sent there, and is inferred to be taken alike (the member names the
        // record's own type).
        let patch = RecordPatch {
            rtype: "SOA",
            data: None,
            ttl: Some(ttl.as_secs()),
            extra: Extra::default(),
        };
        match self.api.update_record(zone, *id, &patch).await? {
            Written::Done => Ok(()),
            // The SOA record cannot be deleted: its identifier is gone only with the domain,
            // which changed between the read and the write.
            Written::NotFound => Err(Error::Conflict {
                detail: Detail::constant(
                    "the SOA record was not found by its identifier; the domain changed between \
                     the read and the write",
                ),
                maybe_applied: false,
            }),
        }
    }

    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        check(update)
    }
}

#[cfg(test)]
mod tests {
    use super::{check, fields, zone_file_soa};
    use crate::error::ErrorKind;
    use crate::name::{DomainName, TargetName};
    use crate::record::{RrsetTtl, SoaFields};

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    /// The zone file as observed on 2026-12-09, with the mock's names.
    const ZONE_FILE: &str = "$TTL 1800\nexample.org. IN SOA ns1.digitalocean.test. \
                             hostmaster.example.org. 1796827358 10800 3600 604800 1800\n\
                             example.org. 1800 IN NS ns1.digitalocean.test.\n";

    #[test]
    fn the_zone_file_gives_the_soa() {
        let read = fields(Some(1800), ZONE_FILE, &zone());
        assert_eq!(
            read,
            SoaFields {
                mname: Some(TargetName::parse("ns1.digitalocean.test.").unwrap()),
                rname: Some(TargetName::parse("hostmaster.example.org.").unwrap()),
                serial: None,
                refresh: Some(10800),
                retry: Some(3600),
                expire: Some(604_800),
                minimum: Some(1800),
                ttl: Some(RrsetTtl::from_secs(1800).unwrap()),
            }
        );
        // `@`, a TTL, upper case and a comment.
        let other = "@ 1800 in soa NS1.example.net. h.example.org. 1 2 3 4 5 ; c\n";
        let soa = zone_file_soa(other, &zone()).unwrap();
        assert_eq!((soa.refresh, soa.minimum), (2, 5));
        // No SOA line, another owner, the multi-line form, a field that is no number: nothing
        // but the TTL.
        for file in [
            "",
            "$TTL 1800\n",
            "sub.example.org. IN SOA a.example. b.example. 1 2 3 4 5\n",
            "example.org. IN SOA a.example. b.example. ( 1 2 3 4 5 )\n",
            "example.org. IN SOA a.example. b.example. 1 2 3 4 x\n",
        ] {
            assert_eq!(
                fields(Some(600), file, &zone()),
                SoaFields {
                    ttl: Some(RrsetTtl::from_secs(600).unwrap()),
                    ..SoaFields::default()
                },
                "{file:?}"
            );
        }
    }

    #[test]
    fn minimum_and_ttl_go_together_from_300() {
        let ttl = |n| Some(RrsetTtl::from_secs(n).unwrap());
        for (minimum, secs) in [(300, 300), (7200, 7200)] {
            let update = SoaFields {
                minimum: Some(minimum),
                ttl: ttl(secs),
                ..SoaFields::default()
            };
            assert!(check(&update).is_ok(), "{update:?}");
        }
        for update in [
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
                ttl: ttl(900),
                ..SoaFields::default()
            },
            SoaFields {
                minimum: Some(299),
                ttl: ttl(299),
                ..SoaFields::default()
            },
        ] {
            assert_eq!(
                check(&update).unwrap_err().kind(),
                ErrorKind::InvalidInput,
                "{update:?}"
            );
        }
    }
}
