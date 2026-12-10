//! The apex steps (design sections 3.10 and 6.3), for any provider: `get_soa`, `update_soa` of
//! every offered field in turn with its `Unchanged` repeat, the refusals before any request (the
//! fields not offered included), and the replacement of the NS rrset at the zone apex and back,
//! each as far as the provider's capabilities offer it.
//!
//! One function serves every provider. Each `<id>_apex_steps_hold_against_the_mock` runs it
//! against the provider's mock through [`twin`] (every step must succeed there, and the restore
//! of the live test is checked after a body that stopped half-way); `live_<id>_apex` runs it in a
//! throwaway zone (`common::live::apex`), and `tests/rfc2136_servers.rs` against local BIND, Knot
//! DNS and PowerDNS. Outside the mock a step the provider refuses is printed and the run goes on
//! (`strict` false), so that one run records what the provider does (design section 6.2); the
//! caller judges the report. What the client reports is still checked everywhere: a `Replaced`
//! whose read-back does not show the value fails, and a refusal the client owes before any
//! request must send none.
#![allow(clippy::print_stderr)]

use zonewright::{
    DomainName, Error, ErrorKind, Expect, OperationPart, Provider, RecordData, RecordType, RrSet,
    RrsetTtl, SetOutcome, SoaField, SoaFields, TargetName,
};

/// What a run of [`apex_steps`] found, for the caller's own checks.
#[derive(Debug, Default)]
pub struct ApexReport {
    /// The fields `update_soa` changed and the read-back showed.
    pub taken: Vec<SoaField>,
    /// The fields whose update failed, with the error's kind.
    pub refused: Vec<(SoaField, ErrorKind)>,
    /// The serial before the first update and after the last, as `get_soa` read them.
    pub serials: (Option<u32>, Option<u32>),
    /// The apex NS replacement and its way back succeeded.
    pub apex_ns_replaced: bool,
    /// The apex NS replacement failed, with the error's kind.
    pub apex_ns_refused: Option<ErrorKind>,
}

/// A time of the SOA changed to another whole number of hours: an hour less; two hours where the
/// time is one hour; one hour where it is less. Whole hours, because one provider takes nothing
/// else (reg.ru, `src/providers/regru/soa.rs`); never above an hour from below it, because one
/// provider takes MINIMUM up to an hour only (Gcore, `src/providers/gcore_shared/soa.rs`).
fn other_time(secs: u32) -> u32 {
    match secs {
        0..3600 => 3600,
        3600 => 7200,
        _ => secs - 3600,
    }
}

/// A name below `zone` that is not `current`.
fn other_name(label: &str, zone: &DomainName, current: Option<&TargetName>) -> Option<TargetName> {
    let first = TargetName::parse(&format!("{label}.{zone}")).ok()?;
    if current == Some(&first) {
        TargetName::parse(&format!("{label}-2.{zone}")).ok()
    } else {
        Some(first)
    }
}

/// `field` of `fields` changed to a distinct value of the same kind; `None` for a field the
/// current SOA does not report.
pub fn changed(fields: &SoaFields, field: SoaField, zone: &DomainName) -> Option<SoaFields> {
    let mut update = SoaFields::default();
    match field {
        SoaField::Mname => update.mname = other_name("ns-zw-mname", zone, fields.mname.as_ref()),
        SoaField::Rname => {
            update.rname = other_name("hostmaster-zw", zone, fields.rname.as_ref());
        }
        SoaField::Serial => update.serial = fields.serial.map(|s| s.wrapping_add(1)),
        SoaField::Refresh => update.refresh = fields.refresh.map(other_time),
        SoaField::Retry => update.retry = fields.retry.map(other_time),
        SoaField::Expire => update.expire = fields.expire.map(other_time),
        SoaField::Minimum => update.minimum = fields.minimum.map(other_time),
        SoaField::Ttl => {
            update.ttl = match fields.ttl? {
                RrsetTtl::Explicit(ttl) => {
                    Some(RrsetTtl::from_secs(other_time(ttl.as_secs())).ok()?)
                }
                _ => return None,
            };
        }
    }
    (!update.is_empty()).then_some(update)
}

/// `update`, which names MINIMUM or the TTL of the SOA rrset alone, with the other named too and
/// given the same value: for a provider that sets both from one value and takes an update only
/// with both (Gcore's `nx_ttl`, DigitalOcean's SOA `ttl`; their clients refuse one alone with
/// `InvalidInput` before any request). `None` where `update` names neither, or both, or the
/// other is not offered.
fn paired(caps: &zonewright::Capabilities, update: &SoaFields) -> Option<SoaFields> {
    let mut pair = update.clone();
    match (update.minimum, update.ttl) {
        (Some(minimum), None) if caps.can_update_soa(SoaField::Ttl) => {
            pair.ttl = Some(RrsetTtl::from_secs(minimum).ok()?);
        }
        (None, Some(ttl)) if caps.can_update_soa(SoaField::Minimum) => {
            pair.minimum = Some(ttl.explicit()?.as_secs());
        }
        _ => return None,
    }
    Some(pair)
}

/// `update_soa` of `update`; where the client refuses it before any request with
/// `InvalidInput` and [`paired`] gives a pair, `update_soa` of the pair instead. The update
/// sent last, and its result.
async fn update_or_pair(
    client: &impl Provider,
    zone: &DomainName,
    update: SoaFields,
    label: &str,
    requests: &impl Fn() -> usize,
) -> (SoaFields, Result<SetOutcome, Error>) {
    let sent = requests();
    super::live::stop_if_rate_refused(label);
    let result = client.update_soa(zone, &update).await;
    match (&result, paired(client.capabilities(), &update)) {
        (Err(e), Some(pair)) if e.kind() == ErrorKind::InvalidInput && requests() == sent => {
            eprintln!("{label}: {e}; MINIMUM and the TTL are sent together");
            super::live::stop_if_rate_refused(label);
            let result = client.update_soa(zone, &pair).await;
            (pair, result)
        }
        _ => (update, result),
    }
}

/// An update of `field` alone with some valid value, for a refusal before any request.
fn naming(field: SoaField, zone: &DomainName) -> SoaFields {
    let name = || TargetName::parse(&format!("ns-zw-refused.{zone}")).ok();
    let mut update = SoaFields::default();
    match field {
        SoaField::Mname => update.mname = name(),
        SoaField::Rname => update.rname = name(),
        SoaField::Serial => update.serial = Some(1),
        SoaField::Refresh => update.refresh = Some(3600),
        SoaField::Retry => update.retry = Some(3600),
        SoaField::Expire => update.expire = Some(3600),
        SoaField::Minimum => update.minimum = Some(3600),
        SoaField::Ttl => update.ttl = RrsetTtl::from_secs(3600).ok(),
    }
    update
}

/// Runs the steps at the apex of `zone`. `extra_ns` is the target of the NS record added to the
/// apex set and removed again (a name no server needs an address of). `strict`: every step must
/// succeed (the mock); otherwise a refused step is printed and reported. `requests` counts the
/// requests the client sent so far (a constant where nobody counts them): every refusal the
/// client owes before any request is checked to send none.
pub async fn apex_steps(
    client: &impl Provider,
    zone: &DomainName,
    extra_ns: &str,
    strict: bool,
    label: &str,
    requests: impl Fn() -> usize,
) -> ApexReport {
    let mut report = ApexReport::default();
    let caps = client.capabilities();
    if caps.get_soa {
        soa_steps(client, zone, strict, label, &requests, &mut report).await;
    } else {
        eprintln!("{label}: NOT APPLICABLE: get_soa is not offered");
        let before = requests();
        super::live::stop_if_rate_refused(label);
        let refused = client.get_soa(zone).await;
        assert_eq!(kind(&refused), ErrorKind::Unsupported, "{label}");
        assert_eq!(
            requests(),
            before,
            "{label}: get_soa refused with a request"
        );
    }
    if caps.apex_ns.is_writable() {
        super::live::stop_if_rate_refused(label);
        apex_ns_steps(
            client,
            zone,
            extra_ns,
            strict,
            label,
            &requests,
            &mut report,
        )
        .await;
    } else {
        eprintln!("{label}: NOT APPLICABLE: the apex NS rrset is not writable");
        let ns = RrSet::new(
            zone.clone(),
            RecordType::NS,
            None,
            [RecordData::parse(RecordType::NS, extra_ns).unwrap()],
        )
        .unwrap();
        let before = requests();
        super::live::stop_if_rate_refused(label);
        let refused = client
            .set_rrset(zone, &ns, Expect::Matches(&ns))
            .await
            .unwrap_err();
        assert_eq!(
            refused.unsupported_part(),
            Some(OperationPart::ApexNs),
            "{label}: {refused:?}"
        );
        assert_eq!(
            requests(),
            before,
            "{label}: the apex NS refusal sent a request"
        );
    }
    report
}

/// The SOA part of [`apex_steps`].
async fn soa_steps(
    client: &impl Provider,
    zone: &DomainName,
    strict: bool,
    label: &str,
    requests: &impl Fn() -> usize,
    report: &mut ApexReport,
) {
    let caps = client.capabilities();
    // 1. The SOA as read.
    let before = client.get_soa(zone).await.unwrap();
    eprintln!("{label}: get_soa: {before:?}");
    let first_serial = before.serial;

    // 2. Every offered field in turn, read back, then the same update again: `Unchanged`. A
    // field not offered is refused before any request.
    for field in SoaField::ALL {
        if !caps.can_update_soa(field) {
            eprintln!("{label}: NOT APPLICABLE: {field} is not offered");
            let sent = requests();
            super::live::stop_if_rate_refused(label);
            let refused = client
                .update_soa(zone, &naming(field, zone))
                .await
                .unwrap_err();
            assert_eq!(
                refused.unsupported_part(),
                caps.update_soa.then_some(OperationPart::SoaField(field)),
                "{label}: {field}: {refused:?}"
            );
            assert_eq!(requests(), sent, "{label}: {field}: refused with a request");
            continue;
        }
        if report.taken.contains(&field) {
            eprintln!("{label}: {field} was changed with the other of its pair");
            continue;
        }
        super::live::stop_if_rate_refused(label);
        let current = client.get_soa(zone).await.unwrap();
        let Some(update) = changed(&current, field, zone) else {
            eprintln!("{label}: {field} is not reported, so it is not changed");
            continue;
        };
        super::live::stop_if_rate_refused(label);
        let (update, result) = update_or_pair(client, zone, update, label, requests).await;
        match result {
            Ok(outcome) => {
                assert_eq!(outcome, SetOutcome::Replaced, "{label}: {field}");
                super::live::stop_if_rate_refused(label);
                let after = client.get_soa(zone).await.unwrap();
                assert_eq!(
                    after.updated_by_named(&update),
                    after,
                    "{label}: {field} reads back as requested"
                );
                // A field not named keeps its value, the serial excepted (the client sends the
                // serial as read plus one where the update names none at RFC 2136; a provider
                // may move it).
                for other in SoaField::ALL {
                    if !update.named().any(|named| named == other) && other != SoaField::Serial {
                        assert!(
                            same(&current, &after, other),
                            "{label}: {other} moved with an update of {field}"
                        );
                    }
                }
                eprintln!(
                    "{label}: update_soa {field}: taken; serial {:?} -> {:?}",
                    current.serial, after.serial
                );
                super::live::stop_if_rate_refused(label);
                let again = client.update_soa(zone, &update).await.unwrap();
                assert_eq!(again, SetOutcome::Unchanged, "{label}: {field} repeated");
                report.taken.extend(update.named());
            }
            Err(e) => {
                super::live::note(&e);
                super::live::stop_if_rate_refused(label);
                eprintln!("{label}: update_soa {field}: {e}");
                assert!(!strict, "{label}: update_soa {field}: {e:?}");
                assert_ne!(e.kind(), ErrorKind::Unsupported, "{label}: {field}");
                report.refused.push((field, e.kind()));
            }
        }
    }

    if !caps.update_soa {
        report.serials = (first_serial, first_serial);
        return;
    }
    // 3. Refused before any request: an empty update, the provider's default as the TTL; and
    // after the read, a serial that does not follow the one read.
    let sent = requests();
    super::live::stop_if_rate_refused(label);
    let empty = client.update_soa(zone, &SoaFields::default()).await;
    assert_eq!(kind(&empty), ErrorKind::InvalidInput, "{label}: empty");
    let default_ttl = SoaFields {
        ttl: Some(RrsetTtl::ProviderDefault),
        ..SoaFields::default()
    };
    super::live::stop_if_rate_refused(label);
    let refused = client.update_soa(zone, &default_ttl).await;
    let expected = if caps.can_update_soa(SoaField::Ttl) {
        ErrorKind::InvalidInput
    } else {
        ErrorKind::Unsupported
    };
    assert_eq!(kind(&refused), expected, "{label}: default");
    assert_eq!(requests(), sent, "{label}: refused with a request");
    super::live::stop_if_rate_refused(label);
    let now = client.get_soa(zone).await.unwrap();
    if caps.can_update_soa(SoaField::Serial)
        && let Some(serial) = now.serial
    {
        let smaller = SoaFields {
            serial: Some(serial.wrapping_sub(1)),
            ..SoaFields::default()
        };
        super::live::stop_if_rate_refused(label);
        let refused = client.update_soa(zone, &smaller).await;
        assert_eq!(kind(&refused), ErrorKind::InvalidInput, "{label}: smaller");
        super::live::stop_if_rate_refused(label);
        assert_eq!(client.get_soa(zone).await.unwrap(), now, "{label}");
    }
    report.serials = (first_serial, now.serial);
}

/// The apex NS part of [`apex_steps`]: one target added under `Matches`, read back, then the set
/// as it was; `Any`, `Absent` and a delete refused before any request.
async fn apex_ns_steps(
    client: &impl Provider,
    zone: &DomainName,
    extra_ns: &str,
    strict: bool,
    label: &str,
    requests: &impl Fn() -> usize,
    report: &mut ApexReport,
) {
    let original = client
        .get_rrset(zone, zone, RecordType::NS)
        .await
        .unwrap()
        .expect("the zone has an NS rrset at its apex");
    eprintln!("{label}: apex NS: {original:?}");
    let extra = RecordData::parse(RecordType::NS, extra_ns).unwrap();
    let wider = RrSet::new(
        zone.clone(),
        RecordType::NS,
        original.ttl(),
        original.records().iter().cloned().chain([extra]),
    )
    .unwrap();
    let sent = requests();
    for expect in [Expect::Any, Expect::Absent] {
        super::live::stop_if_rate_refused(label);
        let refused = client.set_rrset(zone, &wider, expect).await;
        assert_eq!(kind(&refused), ErrorKind::InvalidInput, "{label}");
    }
    super::live::stop_if_rate_refused(label);
    let deleted = client
        .delete_rrset(zone, zone, RecordType::NS, Expect::Matches(&original))
        .await;
    assert_eq!(kind(&deleted), ErrorKind::InvalidInput, "{label}");
    assert_eq!(
        requests(),
        sent,
        "{label}: an apex NS refusal sent a request"
    );
    super::live::stop_if_rate_refused(label);
    match client
        .set_rrset(zone, &wider, Expect::Matches(&original))
        .await
    {
        Ok(outcome) => {
            assert_eq!(outcome, SetOutcome::Replaced, "{label}");
            super::live::stop_if_rate_refused(label);
            let read = client
                .get_rrset(zone, zone, RecordType::NS)
                .await
                .unwrap()
                .unwrap();
            assert!(read.same_records(&wider), "{label}: {read:?}");
            super::live::stop_if_rate_refused(label);
            let again = client
                .set_rrset(zone, &wider, Expect::Matches(&read))
                .await
                .unwrap();
            assert_eq!(again, SetOutcome::Unchanged, "{label}: repeated");
            super::live::stop_if_rate_refused(label);
            let back = client
                .set_rrset(zone, &original, Expect::Matches(&read))
                .await
                .unwrap();
            assert_eq!(back, SetOutcome::Replaced, "{label}");
            super::live::stop_if_rate_refused(label);
            let read = client
                .get_rrset(zone, zone, RecordType::NS)
                .await
                .unwrap()
                .unwrap();
            assert!(read.same_records(&original), "{label}: {read:?}");
            eprintln!("{label}: apex NS: replaced and put back");
            report.apex_ns_replaced = true;
        }
        Err(e) => {
            super::live::note(&e);
            super::live::stop_if_rate_refused(label);
            eprintln!("{label}: apex NS replacement: {e}");
            assert!(!strict, "{label}: apex NS: {e:?}");
            report.apex_ns_refused = Some(e.kind());
            let read = client
                .get_rrset(zone, zone, RecordType::NS)
                .await
                .unwrap()
                .unwrap();
            assert!(read.same_records(&original), "{label}: {read:?}");
        }
    }
}

/// The mock twin of the apex test (`<id>_apex_steps_hold_against_the_mock`): [`apex_steps`],
/// strict; then a body that stopped half-way (one offered SOA field and the apex NS set
/// changed) and the restore of the live test (`common::live::restore_apex`), after which every
/// offered field but the serial and the apex NS set are as they were before the steps; and a
/// restore with nothing to do, which leaves them so.
pub async fn twin(client: &impl Provider, zone: &DomainName, requests: impl Fn() -> usize) {
    let caps = client.capabilities();
    let original = super::live::apex_state(client, zone).await.unwrap();
    let report = apex_steps(
        client,
        zone,
        "ns-zw-apex.example.net.",
        true,
        "mock",
        &requests,
    )
    .await;
    assert!(report.refused.is_empty(), "{report:?}");
    assert_eq!(report.apex_ns_replaced, caps.apex_ns.is_writable());

    // A body that stopped half-way.
    let now = super::live::apex_state(client, zone).await.unwrap();
    if let Some(soa) = &now.soa
        && let Some(update) = caps
            .soa_fields
            .iter()
            .filter(|field| **field != SoaField::Serial)
            .find_map(|field| changed(soa, *field, zone))
    {
        let (_, outcome) = update_or_pair(client, zone, update, "mock", &requests).await;
        assert_eq!(outcome.unwrap(), SetOutcome::Replaced);
    }
    if let Some(ns) = &original.ns {
        let wider = RrSet::new(
            zone.clone(),
            RecordType::NS,
            ns.ttl(),
            ns.records().iter().cloned().chain([RecordData::parse(
                RecordType::NS,
                "ns-zw-left.example.net.",
            )
            .unwrap()]),
        )
        .unwrap();
        client
            .set_rrset(zone, &wider, Expect::Matches(ns))
            .await
            .unwrap();
    }
    for _ in 0..2 {
        let left = super::live::restore_apex(client, zone, &original).await;
        assert!(left.is_empty(), "{left:?}");
        let now = super::live::apex_state(client, zone).await.unwrap();
        if let (Some(before), Some(after)) = (&original.soa, &now.soa) {
            for &field in caps.soa_fields {
                if field != SoaField::Serial {
                    assert!(same(before, after, field), "{field}: {after:?}");
                }
            }
        }
        if let (Some(before), Some(after)) = (&original.ns, &now.ns) {
            assert!(after.same_records(before), "{after:?}");
        }
    }
}

fn kind<T: std::fmt::Debug>(result: &Result<T, Error>) -> ErrorKind {
    result
        .as_ref()
        .map(|_| ())
        .map_err(Error::kind)
        .unwrap_err()
}

/// `field` has the same value in both.
pub fn same(a: &SoaFields, b: &SoaFields, field: SoaField) -> bool {
    match field {
        SoaField::Mname => a.mname == b.mname,
        SoaField::Rname => a.rname == b.rname,
        SoaField::Serial => a.serial == b.serial,
        SoaField::Refresh => a.refresh == b.refresh,
        SoaField::Retry => a.retry == b.retry,
        SoaField::Expire => a.expire == b.expire,
        SoaField::Minimum => a.minimum == b.minimum,
        SoaField::Ttl => a.ttl == b.ttl,
    }
}

/// The fields `update` names, compared without the crate-private helpers.
pub trait UpdatedByNamed {
    fn updated_by_named(&self, update: &SoaFields) -> SoaFields;
}

impl UpdatedByNamed for SoaFields {
    fn updated_by_named(&self, update: &SoaFields) -> SoaFields {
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
