//! The SOA of a zone: the two times reg.ru lets an account read, and the one of them the client
//! changes, through the SOA layer of the crate (`crate::soa`).
//!
//! The API has no SOA record. `zone/get_resource_records` answers the zone's `soa` object next
//! to its records, and `zone/update_soa` changes it ([`super::api::Api::soa`] and
//! [`super::api::Api::update_soa`] have the sources). Both carry two times:
//!
//! - `ttl`, "for the entire zone": the TTL of every record of the zone and of the SOA, which
//!   `get_soa` reports as [`SoaField::Ttl`]. Records at reg.ru have no TTL of their own
//!   (`meta.rs`, `ttl`), so a change of it changes the TTL every record of the zone is served
//!   with. Observed against the live API of reg.ru on 2026-12-08 (probe `soa`): `ttl` `1h` made
//!   both name servers serve every record of the zone, and the SOA, with 3600. `update_soa`
//!   changes the SOA and nothing else, so the TTL is not offered: an update that names it is
//!   `Error::Unsupported` (part `SoaField(Ttl)`) before any request;
//! - `minimum_ttl`, "for the NXDOMAIN answers": the TTL of negative answers, which is
//!   [`SoaField::Minimum`] (RFC 2308 section 4), the one field `update_soa` changes.
//!
//! MNAME, RNAME, the serial, REFRESH, RETRY and EXPIRE are neither reported nor parameters of
//! `zone/update_soa`: [`get_soa`](crate::Provider::get_soa) reports them as `None`, and an update
//! that names one is `Error::Unsupported` before any request. The serial is the provider's
//! (`SoaSerial::Provider`): observed against the live API of reg.ru on 2026-12-09 (a probe of
//! plain calls on the test zone), each applied change of MINIMUM moved the serial both name
//! servers served; whether a change of a record moves it was not probed.
//!
//! # The form of a time
//!
//! The API spells a time as a number and a unit: the documentation's examples are `2h` and
//! `1h`, the listing was seen to answer `1d` and `3h` (2026-12-06), and `1h` and `1d` were
//! written (2026-12-08). The client reads a number followed by `h` or `d` (hours, days) and
//! nothing else; any other spelling of a read time is `Error::Protocol`. It writes a time of
//! whole days as `<n>d` and one of whole hours as `<n>h`; a time that is not a whole number of
//! hours is `Error::InvalidInput` before any request, since no other unit was seen taken.
//!
//! # The write
//!
//! `zone/update_soa` always carries both times: MINIMUM as named and the TTL of the zone as read,
//! unchanged. The TTL is required: observed against the live API of reg.ru on 2026-12-09,
//! `minimum_ttl` alone was refused in the domain's entry (`NO_PARAM`, `error_params`
//! `{"ttl": null}`, inside a top-level `success`), and `minimum_ttl` with `ttl` resent as read
//! changed MINIMUM and nothing else (the whole listing, records and `soa`, equal before and
//! after; the name servers served the SOA and NS with TTL 86400 before and after). The request
//! carries no condition (`Preconditions::ReadThenWrite`): a time another writer changes between
//! the read and the write is overwritten with the value read, the TTL of the zone included.
//!
//! The read after the write is the layer's (`crate::soa`), and it is what makes an answer of
//! `success` mean anything. Observed against the live API of reg.ru on 2026-12-09: MINIMUM `1h`,
//! `2h` (the live test `live_regru_apex`, which does not ask the name servers) and `3h` were
//! applied, the listing showing the new value at once; `1h` and `3h` were served; `4h` was answered `success` with the domain's entry `success` and was not applied:
//! the listing read at once still had `3h`, and neither name server served another MINIMUM
//! within 10 minutes. Which values the API takes beyond those is not established, so the client
//! sends any whole number of hours or days and does not choose for the provider. A value the
//! API drops so is found by the read after the write and reported as `Error::Rejected` with
//! `maybe_applied` true and a detail naming MINIMUM (the layer's error for a provider that
//! answered success and kept another value: the provider refused the value in effect, and
//! `maybe_applied` is true because it answered success, so this side cannot exclude a later
//! application). Nothing is retried. The name servers served an applied MINIMUM 0 to 280 seconds
//! after the change (observed on 2026-12-09, one server at once and the other after 280 s); the
//! listing, which the read uses, showed it
//! at once, so `update_soa` returns before every name server serves it.

use crate::error::Error;
use crate::name::DomainName;
use crate::record::{RrsetTtl, SoaFields};
use crate::redact::Detail;
use crate::soa::SoaBackend;

use super::api::SoaTimes;
use super::client::Regru;

/// Seconds in an hour and in a day.
const HOUR: u32 = 3600;
const DAY: u32 = 86_400;

/// A time as the API spells it (module documentation, "The form of a time"): `None` for any
/// other spelling, or a number of seconds beyond `u32`.
pub(super) fn read_time(text: &str) -> Option<u32> {
    let text = text.trim();
    let (number, unit) = match (text.strip_suffix('h'), text.strip_suffix('d')) {
        (Some(number), _) => (number, HOUR),
        (_, Some(number)) => (number, DAY),
        _ => return None,
    };
    if number.is_empty() || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse::<u32>().ok()?.checked_mul(unit)
}

/// A time as the client writes it: whole days as `<n>d`, whole hours as `<n>h`; `None` for zero
/// and for a time that is not a whole number of hours.
pub(super) fn write_time(secs: u32) -> Option<String> {
    if secs == 0 {
        None
    } else if secs.is_multiple_of(DAY) {
        Some(format!("{}d", secs / DAY))
    } else if secs.is_multiple_of(HOUR) {
        Some(format!("{}h", secs / HOUR))
    } else {
        None
    }
}

/// The fields of the `soa` object: the TTL and MINIMUM.
fn fields(times: &SoaTimes) -> Result<SoaFields, Error> {
    let read = |time: Option<&String>| {
        time.and_then(|t| read_time(t)).ok_or_else(|| Error::Protocol {
            detail: Detail::constant(
                "the provider's SOA times are not in a form the client reads (a number of hours \
                 or days)",
            ),
            maybe_applied: false,
        })
    };
    let ttl = RrsetTtl::from_secs(read(times.ttl.as_ref())?).map_err(|_| Error::Protocol {
        detail: Detail::constant("the provider's TTL of the zone is out of range"),
        maybe_applied: false,
    })?;
    Ok(SoaFields {
        minimum: Some(read(times.minimum_ttl.as_ref())?),
        ttl: Some(ttl),
        ..SoaFields::default()
    })
}

/// The refusal of a time the client does not write.
fn unwritable_time() -> Error {
    Error::InvalidInput {
        detail: Detail::constant(
            "the provider takes the SOA times in whole hours or days; this time is not a whole \
             number of hours greater than zero",
        ),
        code: None,
        maybe_applied: false,
    }
}

impl SoaBackend for Regru {
    type SoaContext = ();

    async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, ()), Error> {
        let times = self.api.soa(zone).await?;
        Ok((fields(&times)?, ()))
    }

    async fn write_soa(
        &self,
        zone: &DomainName,
        _context: &(),
        _current: &SoaFields,
        target: &SoaFields,
        _update: &SoaFields,
    ) -> Result<(), Error> {
        // `target` holds both times: those read, with MINIMUM as named. The TTL is never named
        // (it is not offered), so it is sent as read.
        let ttl = target
            .ttl
            .and_then(RrsetTtl::explicit)
            .and_then(|ttl| write_time(ttl.as_secs()))
            .ok_or_else(unwritable_time)?;
        let minimum = target
            .minimum
            .and_then(write_time)
            .ok_or_else(unwritable_time)?;
        self.api.update_soa(zone, &ttl, &minimum).await
    }

    /// MINIMUM only in whole hours or days greater than zero (module documentation). The TTL is
    /// never named here: the layer refuses it before, as a field not offered.
    fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        if update.minimum.is_none_or(|m| write_time(m).is_some()) {
            Ok(())
        } else {
            Err(unwritable_time())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{read_time, write_time};

    /// The forms seen (module documentation), and that nothing else is read.
    #[test]
    fn times_read_and_write_as_seen() {
        assert_eq!(read_time("1d"), Some(86_400));
        assert_eq!(read_time("3h"), Some(10_800));
        assert_eq!(read_time("2h"), Some(7200));
        for other in [
            "", "h", "d", "1", "3600", "1m", "1w", "-1h", "1.5h", "1 h", "h1",
        ] {
            assert_eq!(read_time(other), None, "{other:?}");
        }
        assert_eq!(read_time("4294967295d"), None);
        assert_eq!(write_time(86_400).as_deref(), Some("1d"));
        assert_eq!(write_time(172_800).as_deref(), Some("2d"));
        assert_eq!(write_time(3600).as_deref(), Some("1h"));
        assert_eq!(write_time(90_000).as_deref(), Some("25h"));
        assert_eq!(write_time(0), None);
        assert_eq!(write_time(1800), None);
        assert_eq!(write_time(3601), None);
    }
}
