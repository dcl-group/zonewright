//! Record-level operations: the `WholeSet` shape of the record layer (`crate::rrsets`) over the
//! record set primitives of `rrset.rs`, and the listing of a zone.
//!
//! The native unit is the record set, replaced whole by one `PUT` that the service makes
//! conditional on the etag read or on the absence of a set, hence `Preconditions::Atomic` and
//! `atomic_rrset_write`: a change by another writer between the read and the write makes the
//! write fail, the layer runs the operation once more from the read, and a second failure is
//! `Error::Conflict`. The record layer does the checks, takes the per-name lock, reads,
//! evaluates the expectation and computes the member list; this file turns members into record
//! objects (`content.rs`) and back.
//!
//! What the model does not carry is written back unchanged: the record objects of values that
//! stay are sent as the API returned them, and the record set's `metadata` stays in the body.
//! A record set the client cannot write back whole is refused before any write
//! (`content::RecordSet::unwritable`): an alias, and a set with a property the reference does
//! not document.
//!
//! # Sets that are not plain records
//!
//! An alias record set (`targetResource` with an `id`) takes its value from another Azure
//! resource and has no records of its own (Create Or Update, "Create A recordset with alias
//! target resource"). A listing reports it in `skipped` with `SkipReason::NotPlainRecords`;
//! `get_rrset`, `set_rrset` and `delete_rrset` at that name and type fail with
//! `Error::Rejected` (status `None`) after their read and before any write, and so do the TXT
//! value operations. A listed set of a type the stable API version does not have (the preview
//! version adds DS, NAPTR and TLSA) has no documented record property for this version and is
//! skipped the same way: an assumption, conservative.
//!
//! # Types
//!
//! The ten types of the `RecordType` enumeration of version `2018-05-01`. SOA is written by
//! `update_soa` only (`soa.rs`; "Record sets of type SOA can be updated but not created",
//! Create Or Update), never by `set_rrset` (design section 3.4).
//!
//! # The NS record set at the apex
//!
//! "The NS record set at the zone apex (name '@') gets created automatically with each DNS zone
//! … You can add more name servers to this NS record set … You can also modify the TTL and
//! metadata for this record set. However, removing or modifying the prepopulated Azure DNS name
//! servers isn't allowed." (Records, <https://learn.microsoft.com/en-us/azure/dns/dns-zones-records>;
//! design section 3.6, `ApexNs::WritableKeepingProviderServers`). The read of that set also reads
//! the zone (`GET …/dnsZones/{zone}`, its `properties.nameServers`, Zones Get), and a write of a
//! set without every one of those servers is refused after the read and before any write
//! (`Error::InvalidInput`). The record layer accepts the write only under `Expect::Matches`; the
//! write is the conditional `PUT` of every record set (`If-Match`).
//!
//! # Limits left to the service
//!
//! The documentation states 20 records per record set, 400 records per TXT record set and 4,096
//! characters in all the TXT strings of one record set ("DNS zones and records", Limits,
//! <https://learn.microsoft.com/en-us/azure/dns/dns-zones-records>), and says that limits can be
//! raised through support. The client does not check them before a request: a check would
//! refuse a write that an account with a raised limit may make. A write over a limit costs one
//! request and comes back `Error::Rejected` with the service's code.

use serde_json::Value;

use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::DomainName;
use crate::provider::{SkipReason, ZoneListing};
use crate::record::{RecordData, RecordType, RrsetTtl};
use crate::redact::Detail;
use crate::rrsets::{
    self, Current, Found, Listing, Member, RrsetBase, SetTtl, Stored, WholeChange, WholeSet,
};

use super::api::RecordSet;
use super::client::AzureDns;
use super::content::{self, not_plain, protocol};

impl RrsetBase for AzureDns {
    fn provider(&self) -> ProviderId {
        ProviderId::AzureDns
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        content::write(rtype, data).is_some()
    }
}

/// The record layer's view of a record set the API returned.
fn found(rtype: RecordType, set: RecordSet) -> Result<Found<Value, RecordSet>, Error> {
    let records = set
        .records()?
        .into_iter()
        .map(|item| Stored {
            data: content::read(rtype, &item),
            enabled: true,
            ttl: None,
            handle: item,
        })
        .collect();
    Ok(Found {
        records,
        ttl: set.ttl().and_then(|ttl| RrsetTtl::from_secs(ttl).ok()),
        snapshot: set,
    })
}

/// What a read hands to the write. The zone name is the key of every path; for the NS record
/// set at the apex the read also holds the name servers Azure DNS assigned to the zone.
// `pub(crate)`: the `Context` of the client's `WholeSet` implementation, a crate-wide trait.
#[derive(Clone, Debug, Default)]
pub(crate) struct ReadContext {
    /// The zone's `properties.nameServers` as NS data; `None` for every other record set.
    assigned: Option<Vec<RecordData>>,
}

impl AzureDns {
    /// The name servers Azure DNS assigned to `zone` (Zones Get, `properties.nameServers`), as
    /// NS data. A zone the answer reports without them is an answer the client cannot use: the
    /// apex NS record set is not written without them.
    async fn assigned_servers(&self, zone: &DomainName) -> Result<Vec<RecordData>, Error> {
        let found = self
            .api
            .zone(zone)
            .await?
            .ok_or_else(|| Error::zone_not_found(zone.clone()))?;
        let servers: Option<Vec<RecordData>> = found
            .name_servers()
            .iter()
            .map(|server| {
                let dotted = if server.ends_with('.') {
                    server.clone()
                } else {
                    format!("{server}.")
                };
                RecordData::parse_provider(RecordType::NS, &dotted, None).ok()
            })
            .collect();
        match servers {
            Some(servers) if !servers.is_empty() => Ok(servers),
            _ => Err(protocol(
                "the provider reported the zone without name servers the client can read",
            )),
        }
    }
}

impl WholeSet for AzureDns {
    /// The record object as the API returned it.
    type Handle = Value;
    type Snapshot = RecordSet;
    type Context = ReadContext;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Current<Value, RecordSet, ReadContext>, Error> {
        let set = self.read_record_set(zone, name, &rtype.to_string()).await?;
        let found = match set {
            Some(set) if set.is_alias() => return Err(not_plain()),
            Some(set) => Some(found(rtype, set)?),
            None => None,
        };
        let assigned = if rtype == RecordType::NS && name == zone {
            Some(self.assigned_servers(zone).await?)
        } else {
            None
        };
        Ok(Current {
            context: ReadContext { assigned },
            found,
        })
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _: &ReadContext,
        prior: Option<&RecordSet>,
        members: &[Member<'_, Value>],
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let records = members
            .iter()
            .map(|member| match member {
                Member::Kept(record) | Member::Enabled(record) => Ok(record.handle.clone()),
                Member::Added(data) => content::write(rtype, data).ok_or(Error::InvalidInput {
                    detail: crate::redact::Detail::constant(
                        "the provider's encoding of this record data is not established",
                    ),
                    code: None,
                    maybe_applied: false,
                }),
            })
            .collect::<Result<Vec<Value>, Error>>()?;
        let ttl = match ttl {
            SetTtl::Requested(RrsetTtl::Explicit(ttl))
            | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => Some(ttl.as_secs()),
            // An existing record set whose TTL the read did not state keeps what the API
            // returned, if anything.
            SetTtl::Existing(None) => None,
            // No default TTL of its own: the layer never passes it, and the setting stands in.
            SetTtl::Existing(Some(RrsetTtl::ProviderDefault))
            | SetTtl::Default
            | SetTtl::Requested(RrsetTtl::ProviderDefault) => Some(self.ttl),
        };
        self.write_record_set(zone, name, &rtype.to_string(), prior, records, ttl)
            .await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _: &ReadContext,
        prior: &RecordSet,
    ) -> Result<(), Error> {
        self.delete_record_set(zone, name, &rtype.to_string(), prior)
            .await
    }

    /// A record set the client cannot write back whole is refused before the write, and so is
    /// an apex NS record set without the name servers Azure DNS assigned to the zone (module
    /// documentation).
    fn check_write(
        &self,
        _: &DomainName,
        _: &DomainName,
        _: RecordType,
        context: &ReadContext,
        change: &WholeChange<'_, Value, RecordSet>,
    ) -> Result<(), Error> {
        if let WholeChange::Write {
            prior: Some(prior), ..
        } = change
            && let Some(e) = prior.unwritable()
        {
            return Err(e);
        }
        if let (Some(assigned), WholeChange::Write { members, .. }) = (&context.assigned, change) {
            let kept = |server: &RecordData| {
                members.iter().any(|member| match member {
                    Member::Kept(record) | Member::Enabled(record) => &record.data == server,
                    Member::Added(data) => *data == server,
                })
            };
            if !assigned.iter().all(kept) {
                return Err(Error::InvalidInput {
                    detail: Detail::constant(
                        "the NS rrset at the zone apex must keep the name servers Azure DNS \
                         assigned to the zone: removing or modifying them isn't allowed",
                    ),
                    code: None,
                    maybe_applied: false,
                });
            }
        }
        Ok(())
    }
}

impl AzureDns {
    /// `list_rrsets`: every record set of the zone, all pages.
    pub(super) async fn list_zone(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        rrsets::check_list(self, zone)?;
        let sets = match self.api.record_sets(zone).await? {
            Some(sets) => sets,
            None if self.api.zone_exists(zone).await? => {
                return Err(protocol(
                    "the provider answered \"not found\" to the listing of a zone it holds",
                ));
            }
            None => return Err(Error::zone_not_found(zone.clone())),
        };
        let mut listing = Listing::new(zone);
        for set in sets {
            let Some(owner) = set.owner.clone() else {
                listing.skip(zone.clone(), &set.type_name, SkipReason::UnsupportedName);
                continue;
            };
            let rtype = match set.type_name.parse::<RecordType>() {
                Ok(rtype) => rtype,
                Err(_) => {
                    listing.skip(owner, &set.type_name, SkipReason::UnknownType);
                    continue;
                }
            };
            if set.is_alias() || content::record_key(&set.type_name).is_none() {
                listing.skip(owner, &set.type_name, SkipReason::NotPlainRecords);
                continue;
            }
            let ttl = set.ttl().and_then(|ttl| RrsetTtl::from_secs(ttl).ok());
            let records: Vec<RecordData> = set
                .records()?
                .iter()
                .map(|item| content::read(rtype, item))
                .collect();
            listing.push(Some(owner), &set.type_name, ttl, records);
        }
        listing.finish(ProviderId::AzureDns)
    }
}
