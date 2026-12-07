//! The record set primitives both layers build on: read one record set by name and type under
//! the zone cache, and interpret the answer to a strict write. `txt.rs` (the TXT value layer) and
//! `records.rs` (the record layer) call these with the API's type name; the rules for each answer
//! live here once.
//!
//! - read: `getRecordSet` with the absolute name ([`absolute`]) and the type, under the zone-ID
//!   cache. A `404` with a freshly resolved zone ID is "no record set"; with a cached ID the zone
//!   is first confirmed with `DnsZone.get`, since the same status answers a missing zone.
//! - after a write: the documentation does not say which status or operation error a failed
//!   condition of the strict call produces (what was observed is below), and the client does
//!   not depend on it. Every refusal is followed by a new read: a set that
//!   differs from the one the write was conditional on (or a zone that is now known under
//!   another ID) is `Error::Conflict`, which both layers answer by running the operation once
//!   more; a delete whose set is gone now is a success; otherwise the refusal is the error.
//!
//! Observed against the live API of Yandex Cloud on 2026-12-06 (plain `updateRecordSets` and
//! `getRecordSet` requests): a failed condition of the strict call is refused in the answer to
//! the request itself, `400` with the gRPC code 9 (`FAILED_PRECONDITION`) in the body, whichever
//! condition failed; only the message tells the three apart: "Some of added RecordSets already
//! exist: {name: ...; type: ...}", "Some of deleted RecordSets have been changed: {...}" and
//! "Some of deleted RecordSets not found: {...}". The documented error mapping would give `409`
//! for the first and `404` for the last; the API does not. A missing record set is `404` with
//! code 5 and "RecordSet not found: ...", an unknown zone identifier `404` with code 5 and `Zone
//! not found: <id>`. The client does not match on these texts: the new read after a refusal
//! decides the same three cases from the state itself and stays right if a text changes, and the
//! `DnsZone.get` after a `404` under a cached identifier does the same for the two `404`s.

use serde_json::Value;

use crate::error::Error;
use crate::http::{Attempt, ZoneId};
use crate::name::DomainName;
use crate::redact::Detail;

use super::api::{Found, Written};
use super::client::YandexCloud;

/// A record set as read: the JSON object the API returned, kept whole so that a deletion repeats
/// it exactly, fields this crate does not model included (design section 11.3).
///
/// Two snapshots are equal when they describe the same record set: the same members, whatever
/// their order, and the same other fields.
#[derive(Clone, Debug)]
pub(crate) struct RecordSet(pub(super) Value);

impl PartialEq for RecordSet {
    fn eq(&self, other: &RecordSet) -> bool {
        normalized(&self.0) == normalized(&other.0)
    }
}

/// `set` with its `data` sorted, for comparison.
fn normalized(set: &Value) -> Value {
    let mut set = set.clone();
    if let Some(Value::Array(data)) = set.get_mut("data") {
        data.sort_by_key(Value::to_string);
    }
    set
}

/// The record set `getRecordSet` returned is the one asked for: its `name` denotes `name` and its
/// `type` is `rtype`. The name is read as the listing reads it ([`owner_name`]): a name without
/// the trailing dot that ends with the zone's name, which could be spelled either way, is not
/// interpreted, so the read fails with `Error::Protocol` instead of returning a set whose name a
/// later write would send back in a spelling the API takes as relative to the zone.
///
/// [`owner_name`]: super::records::owner_name
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/getRecordSet (the answer is a
// `RecordSet` with `name` and `type`).
fn answers(zone: &DomainName, name: &DomainName, rtype: &str, set: &Value) -> bool {
    let Some(text) = set.get("name").and_then(Value::as_str) else {
        return false;
    };
    let same_type = set
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|stated| stated.eq_ignore_ascii_case(rtype));
    same_type && super::records::owner_name(zone, text).as_ref() == Some(name)
}

impl YandexCloud {
    /// The record set of `name` and type `rtype` (the API's spelling), with the zone identifier
    /// the read ended with.
    pub(super) async fn read_set(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
    ) -> Result<(String, Option<Value>), Error> {
        let (zone_id, set) = self
            .zones
            .read_zone(
                zone,
                || self.resolve_zone(zone),
                |id| self.read_set_in(zone, name, rtype, id),
            )
            .await?;
        Ok((zone_id.id, set))
    }

    /// The read phase under the zone cache: the record set in the zone `id`, or `Stale` when the
    /// zone is not known under that identifier.
    async fn read_set_in(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
        id: ZoneId,
    ) -> Result<Attempt<Option<Value>>, Error> {
        match self
            .api
            .record_set(&id.id, absolute(zone, name)?, rtype)
            .await?
        {
            Found::Set(set) if answers(zone, name, rtype, &set) => Ok(Attempt::Done(Some(set))),
            Found::Set(_) => Err(Error::Protocol {
                detail: Detail::constant(
                    "the provider answered with a record set of another name or type",
                ),
                maybe_applied: false,
            }),
            // Resolved during this call: the zone exists, so the record set does not.
            Found::NotFound if id.fresh => Ok(Attempt::Done(None)),
            // Cached: the same status answers a missing zone. Confirm the zone first.
            Found::NotFound => match self.api.zone(&id.id).await? {
                Some(found) if found.zone_name().as_ref() == Some(zone) => Ok(Attempt::Done(None)),
                _ => Ok(Attempt::Stale),
            },
        }
    }

    /// After a write was answered: done, or the refusal interpreted against a new read of the
    /// record set of `name` and `rtype`. `prior` is the set the write was conditional on
    /// (`None`: its absence); `delete` is true for a write that only deletes.
    #[allow(clippy::too_many_arguments)] // Reason: the operation's key plus the write's answer.
    pub(super) async fn settle(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: &str,
        zone_id: &str,
        prior: Option<&RecordSet>,
        written: Written,
        delete: bool,
    ) -> Result<(), Error> {
        let (error, not_found) = match written {
            Written::Done => return Ok(()),
            Written::Refused { error, not_found } => (error, not_found),
        };
        if not_found {
            // The zone identifier may have gone stale; the new read resolves it afresh.
            self.zones.forget(zone);
        }
        let (now_zone, now) = self.read_set(zone, name, rtype).await?;
        if delete && now.is_none() {
            // The record set, and with it every value, is gone.
            return Ok(());
        }
        let current = now.map(RecordSet);
        if now_zone != zone_id || current.as_ref() != prior {
            return Err(Error::Conflict {
                detail: Detail::constant(
                    "the record set changed between the read and the write, and the provider \
                     refused the write",
                ),
                maybe_applied: false,
            });
        }
        Err(error)
    }
}

/// The owner name as the client sends it, in `getRecordSet` and in a record set of
/// `updateRecordSets`: absolute, lowercase (a [`DomainName`] is), with the trailing dot. A name
/// outside the zone is refused here, before any request.
///
/// Observed against the live API of Yandex Cloud on 2026-12-06 (plain `updateRecordSets`
/// requests, then the listing): a name sent with the trailing dot is stored as sent, and the
/// listing states every name that way. A name sent without the trailing dot is taken as relative
/// to the zone even when it ends with the zone's own name: `n.label.example.org` in the zone
/// `example.org.` was stored as `n.label.example.org.example.org.`, and `n-rel.label` as
/// `n-rel.label.example.org.`. A name with an uppercase letter is refused: `400`, code 3,
/// "RecordSet.name is invalid: '...'". A second probe of the same day: `@` as a name is the zone
/// itself, in `updateRecordSets` (the answer and the listing state the zone's name) and in
/// `getRecordSet`; `getRecordSet` takes a name without the trailing dot as relative to the zone
/// too (`p1.label` is found; `p1.label.example.org` is looked up as
/// `p1.label.example.org.example.org.`: `404`) and answers an uppercase name with `404`; a name
/// outside the zone is refused by `updateRecordSets` with `400`, code 9, "'...' does not belong
/// to zone '...'". Only the absolute form is sent: it is the one form that means the same name
/// whatever the name ends with, and it needs no spelling of its own for the apex.
// Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/getRecordSet and
// https://yandex.cloud/en/docs/dns/api-ref/DnsZone/updateRecordSets (`name`: "Domain name"; the
// filter example of listRecordSets, `name="works.on.my.machine."`, spells a name absolute with
// the dot). lego yandexcloud.go:136 and :211-214 sends the sub-domain relative to the zone, which
// the observation above shows is accepted too.
pub(super) fn absolute<'a>(zone: &DomainName, name: &'a DomainName) -> Result<&'a str, Error> {
    if name.is_within(zone) {
        Ok(name.as_str())
    } else {
        Err(Error::name_outside_zone(name.clone(), zone.clone()))
    }
}

/// The TTL of a record set: a string (proto3 JSON int64) or a number; absent is zero, the
/// default value proto3 JSON omits.
pub(super) fn ttl_of(set: &Value) -> Option<u32> {
    match set.get("ttl") {
        None => Some(0),
        Some(Value::String(text)) => text.parse().ok(),
        Some(Value::Number(number)) => number.as_u64().and_then(|n| u32::try_from(n).ok()),
        Some(_) => None,
    }
}

/// The data elements of a record set as the API returned them. A set without its `data` list or
/// with an element that is not a string is an answer the client cannot interpret.
pub(super) fn data_of(set: &Value) -> Result<Vec<&str>, Error> {
    let shape = || Error::Protocol {
        detail: Detail::constant("the provider's record set is not in the expected form"),
        maybe_applied: false,
    };
    set.get("data")
        .and_then(Value::as_array)
        .ok_or_else(shape)?
        .iter()
        .map(|element| element.as_str().ok_or_else(shape))
        .collect()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::answers;
    use crate::name::DomainName;

    fn dn(name: &str) -> DomainName {
        DomainName::parse(name).unwrap()
    }

    #[test]
    fn an_answer_names_the_set_as_the_listing_reads_it() {
        let zone = dn("example.org.");
        let www = dn("www.example.org.");
        let set = |name: &str| json!({"name": name, "type": "A", "data": ["192.0.2.1"]});
        assert!(answers(&zone, &www, "A", &set("www.example.org.")));
        assert!(answers(&zone, &www, "A", &set("www")));
        assert!(!answers(&zone, &www, "AAAA", &set("www.example.org.")));
        // Either reading could be meant; the listing skips it, and so does a read.
        assert!(!answers(&zone, &www, "A", &set("www.example.org")));
    }
}
