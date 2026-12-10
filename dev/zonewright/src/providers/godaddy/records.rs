//! Record and TXT adapters for the individual-record operations in the GoDaddy DNS guide.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{Caa, Mx, RecordData, RecordType, RrsetTtl, Srv, Txt, TxtDialect};
use crate::redact::Detail;
use crate::rrsets::{self, Listing, RecordUpdate, RecordsRead, RrsetBase, SetTtl, Step, Stored};
use crate::values::{self, PerRecordRead, TxtBase, TxtRecord, WriteTtl};

use super::api::{Extras, Record, RecordFields, protocol};
use super::client::GoDaddy;
use super::meta::{META, TTL_MAX, TTL_MIN};

fn owner(record: &RecordFields<'_>, zone: &DomainName) -> Option<DomainName> {
    if record.rtype.eq_ignore_ascii_case("SRV") {
        let service = record.extras.service.as_deref()?;
        let transport = record.extras.protocol.as_deref()?;
        if !is_srv_label(service) || !is_srv_label(transport) {
            return None;
        }
        let name = match record.name.as_ref() {
            "@" => format!("{service}.{transport}"),
            name => format!("{service}.{transport}.{name}"),
        };
        DomainName::from_relative(&name, zone).ok()
    } else {
        DomainName::from_relative(&record.name, zone).ok()
    }
}

fn relative<'a>(name: &'a DomainName, zone: &DomainName) -> Result<&'a str, Error> {
    match name.relative_to(zone) {
        Some("") => Ok("@"),
        Some(name) => Ok(name),
        None => Err(Error::name_outside_zone(name.clone(), zone.clone())),
    }
}

// The GoDaddy SRV editor also splits the DNS owner into service, protocol and name (the
// remaining subdomain, or @): <https://www.godaddy.com/help/add-an-srv-record-19216>.
fn srv_owner(name: &str) -> Option<(&str, &str, &str)> {
    let mut labels = name.splitn(3, '.');
    let service = labels.next()?;
    let protocol = labels.next()?;
    (is_srv_label(service) && is_srv_label(protocol))
        .then(|| (service, protocol, labels.next().unwrap_or("@")))
}

fn is_srv_label(label: &str) -> bool {
    label.starts_with('_') && label.len() > 1 && !label.contains('.')
}

// P1 (2026-12-10): POST and GET kept the submitted JSON string verbatim, but both name
// servers removed an outer quote pair. `"a" "b"` was one string containing `a" "b`.
fn served_txt(data: &str) -> &str {
    data.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(data)
}

// P1: printable ASCII and a tab round-tripped, including whitespace, quotes not paired at
// the ends, and literal backslashes. 255 octets made one string, 256 made strings of 255
// and 1. Empty and non-ASCII input were refused. Neither longer values nor other control
// octets were established; do not send values whose bytes might change at publication.
fn writable_txt(value: &Txt) -> Option<&str> {
    let data = value.as_str()?;
    ((1..=256).contains(&data.len())
        && data.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~'))
        && served_txt(data) == data)
        .then_some(data)
}

pub(super) fn read_data(rtype: RecordType, fields: &RecordFields<'_>) -> RecordData {
    let data = fields.data.as_ref();
    let extras = &fields.extras;
    let parsed =
        match rtype {
            RecordType::MX => extras.priority.zip(TargetName::parse(data).ok()).and_then(
                |(preference, exchange)| {
                    Mx {
                        preference,
                        exchange,
                    }
                    .to_data()
                    .ok()
                },
            ),
            RecordType::SRV => (|| {
                Srv {
                    priority: extras.priority?,
                    weight: extras.weight?,
                    port: extras.port?,
                    target: TargetName::parse(data).ok()?,
                }
                .to_data()
                .ok()
            })(),
            RecordType::CAA => (|| {
                Caa {
                    flags: extras.flag?,
                    tag: extras.tag.as_deref()?.to_owned(),
                    value: data.as_bytes().to_vec(),
                }
                .to_data()
                .ok()
            })(),
            RecordType::TXT => {
                return RecordData::from_provider(rtype, served_txt(data), None, TxtDialect::Raw);
            }
            _ => return RecordData::from_provider(rtype, data, None, TxtDialect::Raw),
        };
    parsed.unwrap_or_else(|| RecordData::non_canonical(data))
}

fn encoding(rtype: RecordType, data: &RecordData) -> Option<(Cow<'_, str>, Extras<'_>)> {
    if !data.is_canonical() {
        return None;
    }
    let mut extras = Extras::default();
    let text = match rtype {
        RecordType::MX => {
            let mx = Mx::from_data(data).ok()?;
            extras.priority = Some(mx.preference);
            Cow::Owned(mx.exchange.to_string())
        }
        RecordType::SRV => {
            let srv = Srv::from_data(data).ok()?;
            extras.priority = Some(srv.priority);
            extras.weight = Some(srv.weight);
            extras.port = Some(srv.port);
            Cow::Owned(srv.target.to_string())
        }
        RecordType::CAA => {
            let caa = Caa::from_data(data).ok()?;
            extras.flag = Some(caa.flags);
            extras.tag = Some(Cow::Owned(caa.tag));
            Cow::Owned(String::from_utf8(caa.value).ok()?)
        }
        RecordType::TXT => {
            let txt = Txt::from_data(data).ok()?;
            Cow::Owned(writable_txt(&txt)?.to_owned())
        }
        _ => Cow::Borrowed(data.as_str()),
    };
    (!text.is_empty() && text.chars().take(513).count() <= 512).then_some((text, extras))
}

fn invalid(message: &'static str) -> Error {
    Error::InvalidInput {
        detail: Detail::constant(message),
        code: None,
        maybe_applied: false,
    }
}

fn conflict(message: &'static str) -> Error {
    Error::Conflict {
        detail: Detail::constant(message),
        maybe_applied: false,
    }
}

fn field_error() -> Error {
    invalid("the provider cannot encode these DNS record fields")
}

fn writable_ttl(ttl: RrsetTtl) -> Result<u32, Error> {
    let seconds = ttl.explicit().map(crate::record::Ttl::as_secs);
    seconds
        .filter(|ttl| (TTL_MIN..=TTL_MAX).contains(ttl))
        .ok_or_else(|| invalid("GoDaddy requires a TTL between 600 and 86400 seconds"))
}

fn fields<'a>(
    name: &'a str,
    rtype: RecordType,
    data: &'a RecordData,
    ttl: u32,
) -> Result<RecordFields<'a>, Error> {
    let (data, mut extras) = encoding(rtype, data).ok_or_else(field_error)?;
    let name = if rtype == RecordType::SRV {
        let (service, transport, suffix) = srv_owner(name).ok_or_else(field_error)?;
        extras.service = Some(Cow::Borrowed(service));
        extras.protocol = Some(Cow::Borrowed(transport));
        suffix
    } else {
        name
    };
    Ok(RecordFields {
        name: Cow::Borrowed(name),
        rtype: Cow::Owned(rtype.to_string()),
        data,
        ttl,
        extras,
    })
}

impl GoDaddy {
    pub(super) async fn records_at(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Vec<Record>, Error> {
        let relative = relative(name, zone)?;
        // The wire name of an SRV record excludes the service and protocol labels.
        let filter = if rtype == RecordType::SRV {
            srv_owner(relative).map(|(_, _, suffix)| suffix)
        } else {
            Some(relative)
        };
        Ok(self
            .api
            .records(zone, filter, Some(rtype))
            .await?
            .into_iter()
            .filter(|record| {
                record.fields.rtype.parse::<RecordType>().ok() == Some(rtype)
                    && owner(&record.fields, zone).as_ref() == Some(name)
            })
            .collect())
    }

    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let records = self.api.records(zone, None, None).await?;
        let mut groups = BTreeMap::<_, (Option<RrsetTtl>, Vec<RecordData>)>::new();
        let mut unknown_types = BTreeSet::new();
        let mut unknown_names = BTreeSet::new();
        let mut listing = Listing::new(zone);
        for record in records {
            let fields = record.fields;
            let Some(name) = owner(&fields, zone).filter(|name| name.is_within(zone)) else {
                unknown_names.insert(fields.rtype);
                continue;
            };
            let Ok(rtype) = fields.rtype.parse::<RecordType>() else {
                unknown_types.insert((name, fields.rtype));
                continue;
            };
            let (ttl, data) = groups.entry((name, rtype)).or_default();
            *ttl = Listing::smallest_ttl([*ttl, RrsetTtl::from_secs(fields.ttl).ok()]);
            data.push(read_data(rtype, &fields));
        }
        for type_name in unknown_names {
            listing.skip(zone.clone(), &type_name, SkipReason::UnsupportedName);
        }
        for (name, type_name) in unknown_types {
            listing.skip(name, &type_name, SkipReason::UnknownType);
        }
        for ((name, rtype), (ttl, data)) in groups {
            if rtype == RecordType::SOA && data.iter().any(|record| !record.is_canonical()) {
                listing.skip(name, "SOA", SkipReason::NotPlainRecords);
            } else {
                listing.push(Some(name), &rtype.to_string(), ttl, data);
            }
        }
        listing.finish(ProviderId::GoDaddy)
    }

    async fn delete_record(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        id: &str,
        value_found: impl Fn(&RecordFields<'_>) -> bool + Send,
    ) -> Result<(), Error> {
        let Some(refusal) = self.api.delete(zone, id).await? else {
            return Ok(());
        };
        let current = self.records_at(zone, name, rtype).await?;
        if current.iter().any(|record| record.record_id == id) {
            Err(refusal)
        } else if current.iter().any(|record| value_found(&record.fields)) {
            Err(conflict(
                "the DNS record's value is now listed under another identifier",
            ))
        } else {
            Ok(())
        }
    }
}

impl RrsetBase for GoDaddy {
    fn provider(&self) -> ProviderId {
        ProviderId::GoDaddy
    }
    fn capabilities(&self) -> &Capabilities {
        &META.capabilities
    }
    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        encoding(rtype, data).is_some()
    }
}

impl rrsets::PerRecord for GoDaddy {
    type Handle = Record;
    type Context = ();

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<RecordsRead<Record, ()>, Error> {
        let records = self
            .records_at(zone, name, rtype)
            .await?
            .into_iter()
            .map(|handle| Stored {
                data: read_data(rtype, &handle.fields),
                enabled: true,
                ttl: RrsetTtl::from_secs(handle.fields.ttl).ok(),
                handle,
            })
            .collect();
        Ok(RecordsRead {
            context: (),
            records,
        })
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &(),
        data: &RecordData,
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let ttl = writable_ttl(ttl.resolve(self.ttl).unwrap_or(self.ttl))?;
        self.api
            .create(zone, &fields(relative(name, zone)?, rtype, data, ttl)?)
            .await
    }

    async fn update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &(),
        record: &Stored<Record>,
        update: &RecordUpdate<'_>,
    ) -> Result<(), Error> {
        let id = &record.handle.record_id;
        let old = &record.handle.fields;
        let ttl = update.ttl.map(writable_ttl).transpose()?.unwrap_or(old.ttl);
        let fields = if let Some(data) = update.data {
            fields(relative(name, zone)?, rtype, data, ttl)?
        } else {
            RecordFields {
                name: Cow::Borrowed(&old.name),
                rtype: Cow::Borrowed(&old.rtype),
                data: Cow::Borrowed(&old.data),
                ttl,
                extras: old.extras.borrowed(),
            }
        };
        let Some(refusal) = self.api.update(zone, id, &fields).await? else {
            return Ok(());
        };
        if self
            .records_at(zone, name, rtype)
            .await?
            .iter()
            .any(|record| record.record_id == *id)
        {
            Err(refusal)
        } else {
            Err(conflict(
                "the DNS record was removed between the read and the replacement",
            ))
        }
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &(),
        record: &Stored<Record>,
    ) -> Result<(), Error> {
        self.delete_record(zone, name, rtype, &record.handle.record_id, |fields| {
            read_data(rtype, fields) == record.data
        })
        .await
    }

    fn prepare_plan(
        &self,
        rtype: RecordType,
        steps: &mut Vec<Step<'_, Record>>,
    ) -> Result<(), Error> {
        if !matches!(rtype, RecordType::MX | RecordType::SRV) {
            return Ok(());
        }
        // A same-target POST is refused as DUPLICATE_RECORD even with a new MX
        // priority or SRV port. Replace the old record by ID instead of removing
        // it first; distinct targets still follow the ordinary create/delete plan.
        for i in 0..steps.len() {
            let Some((step, rest)) = steps.get_mut(i..).and_then(<[_]>::split_first_mut) else {
                break;
            };
            let Step::Create { data, ttl } = *step else {
                continue;
            };
            // Canonical MX and SRV text ends with the target name.
            let Some((_, target)) = data.as_str().rsplit_once(' ') else {
                continue;
            };
            let target = target.trim_end_matches('.');
            let Some((offset, old)) = rest.iter().enumerate().find_map(|(offset, step)| {
                let Step::Delete(old) = *step else {
                    return None;
                };
                old.handle
                    .fields
                    .data
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(target)
                    .then_some((offset, old))
            }) else {
                continue;
            };
            let ttl = ttl.resolve(self.ttl).unwrap_or(self.ttl);
            writable_ttl(ttl)?;
            *step = Step::Update {
                record: old,
                update: RecordUpdate {
                    enable: false,
                    ttl: Some(ttl),
                    data: Some(data),
                },
            };
            steps.remove(i + 1 + offset);
        }
        Ok(())
    }

    fn check_plan(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &(),
        steps: &[Step<'_, Record>],
    ) -> Result<(), Error> {
        for step in steps {
            match step {
                Step::Create { ttl, .. } => {
                    writable_ttl(ttl.resolve(self.ttl).unwrap_or(self.ttl))?;
                    if rtype == RecordType::SRV && srv_owner(relative(name, zone)?).is_none() {
                        return Err(field_error());
                    }
                }
                Step::Update { record, update }
                    if update.ttl.is_none()
                        && !(TTL_MIN..=TTL_MAX).contains(&record.handle.fields.ttl) =>
                {
                    return Err(protocol(
                        "the existing DNS record has a TTL that cannot be sent back",
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

impl TxtBase for GoDaddy {
    fn provider(&self) -> ProviderId {
        ProviderId::GoDaddy
    }
    fn capabilities(&self) -> &Capabilities {
        &META.capabilities
    }
    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn check_value(&self, value: &Txt) -> Result<(), Error> {
        writable_txt(value).map(|_| ()).ok_or_else(|| {
            invalid(
                "GoDaddy TXT takes 1 to 256 ASCII octets, only printable characters or tabs, \
                 and cannot preserve a pair of enclosing double quotes",
            )
        })
    }
}

impl values::PerRecord for GoDaddy {
    type Handle = String;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<PerRecordRead<String>, Error> {
        let records = self
            .records_at(zone, name, RecordType::TXT)
            .await?
            .into_iter()
            .map(|record| TxtRecord {
                value: TxtDialect::Raw.read(served_txt(&record.fields.data)),
                ttl: RrsetTtl::from_secs(record.fields.ttl).ok(),
                handle: record.record_id,
            })
            .collect();
        Ok(PerRecordRead::Records(records))
    }

    async fn create(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: WriteTtl,
    ) -> Result<(), Error> {
        let data = value.as_str().ok_or_else(field_error)?;
        let ttl = writable_ttl(ttl.resolve(self.ttl).unwrap_or(self.ttl))?;
        self.api
            .create(
                zone,
                &RecordFields {
                    name: Cow::Borrowed(relative(name, zone)?),
                    rtype: Cow::Borrowed("TXT"),
                    data: Cow::Borrowed(data),
                    ttl,
                    extras: Extras::default(),
                },
            )
            .await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        record: &TxtRecord<String>,
    ) -> Result<(), Error> {
        self.delete_record(zone, name, RecordType::TXT, &record.handle, |fields| {
            TxtDialect::Raw.read(served_txt(&fields.data)) == record.value
        })
        .await
    }
}
