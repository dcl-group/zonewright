//! The VK Cloud client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation. The layout of a provider module is described in the Selectel v2 client.

use std::collections::BTreeMap;
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::keystone::ProjectScope;
use crate::http::{Http, Keystone, ZoneCache, path_id};
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::name::DomainName;
use crate::operation::Call;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneCheck,
    ZoneInfo, ZoneListing,
};
use crate::providers::stored;
use crate::record::{RecordType, RrSet, RrsetTtl, Txt};
use crate::redact::Detail;
use crate::{rrsets, values};

use super::api::{Api, Zone};
use super::config::{self, VkCloudConfig, VkCloudCredentials};
use super::txt::Op;

/// Why a zone is not usable when the project lists more than one zone of its name.
const AMBIGUOUS: &str = "the project lists more than one zone of this name, with different \
                         identifiers; the client cannot tell which one to change";

/// The result of looking a zone up by name.
enum Lookup {
    /// Exactly one identifier.
    Found(String),
    /// No zone of the name.
    Missing,
    /// Several zones of the name with different identifiers.
    Ambiguous,
}

/// The VK Cloud public DNS client.
///
/// Authenticates with the OpenStack Keystone password exchange, scoped to one project, and
/// sends the token in `X-Auth-Token`. The native unit is the individual record, on paths of its
/// own for each type: TXT value operations create one record per value and delete only the
/// records that hold the value, by identifier, so a writer outside this process cannot lose a
/// value to this client (`ValueGuarantee::PerValue`); a duplicate of a value is possible.
///
/// The record-level operations cover A, AAAA, CNAME, MX, NS, SRV and TXT. Replacing an rrset is
/// several requests (creates, then deletes) and not atomic (`atomic_rrset_write` is false), and a
/// writer outside this process that changes the rrset between the read and the writes is not
/// detected (`Preconditions::ReadThenWrite`). A CNAME is replaced by one in-place update of its
/// target, so a refused change leaves the old record. The API cannot change the TTL of an
/// existing record: a requested TTL that differs from that of a record which stays (a CNAME
/// changed in place included) is `Error::InvalidInput`, and nothing is written.
///
/// The API returns the zone listing and the records of one type in one answer each, without
/// paging, so a listing is bounded by the transport's 4 MiB body limit; a larger one fails.
///
/// Zone identifiers are cached for the life of the client; a stale one is detected and
/// resolved again.
pub struct VkCloud {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: VkCloudConfig,
    /// The API.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new rrset.
    pub(super) ttl: u32,
}

impl fmt::Debug for VkCloud {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("VkCloud")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl VkCloud {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: VkCloudConfig,
        credentials: VkCloudCredentials,
        ctx: &Context,
    ) -> Result<VkCloud, Error> {
        let settings = config.validate(ctx)?;
        let password = &credentials.password;
        if password.expose_secret().is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("password must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::VkCloud)
            .endpoint(&settings.dns)
            .endpoint(&settings.identity)
            // The user name goes out next to the password, and an identity service may quote
            // it back; at VK Cloud it is an e-mail address.
            .secret(&config.username)
            .secret(password.expose_secret())
            .build()?;
        // Source: the provider's token documentation and lego vkcloud.go:102-108 (gophercloud
        // `AuthOptions` with `TenantID`): the token is scoped to the project by its ID.
        let keystone = Keystone::new(
            &settings.identity,
            &config.username,
            &config.user_domain,
            ProjectScope::Id(&config.project_id),
            password,
        )?;
        Ok(VkCloud {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.dns, keystone),
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`; a name
    /// that several zones of the project carry is `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.find_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            Lookup::Ambiguous => Err(Error::Config {
                detail: Detail::constant(AMBIGUOUS),
                maybe_applied: false,
            }),
        }
    }

    /// Looks the zone up by name in the project's listing and compares the names exactly.
    /// Every zone of the name counts: two with different identifiers are ambiguous, never "the
    /// first one".
    // Source: the OpenAPI has no zone-by-name path; lego vkcloud.go:132-143 lists the zones
    // and compares `zone.Zone` with the zone name without the trailing dot (lego takes the
    // first match; this client refuses to guess between several).
    async fn find_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        let listed = self.api.zones().await?;
        match_zone(&listed, zone)
    }

    /// Looks the zone up afresh in `listed`, the project's listing, and caches what it finds.
    fn check_zone(&self, zone: &DomainName, listed: &[Zone]) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match match_zone(listed, zone)? {
            Lookup::Found(id) => {
                self.zones.insert(zone, &id);
                ZoneCheck::new(zone.clone(), true, None)
            }
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::Ambiguous => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(AMBIGUOUS)))
            }
        })
    }
}

/// The rule of [`VkCloud::find_zone`] over a listing of the project's zones, so that `check`
/// lists the zones once for all the zones it is given.
fn match_zone(listed: &[Zone], zone: &DomainName) -> Result<Lookup, Error> {
    let mut found: Option<String> = None;
    for z in listed.iter().filter(|z| is_zone(z, zone)) {
        let id = z.id().ok_or(Error::Protocol {
            detail: Detail::constant("the provider listed the zone without an identifier"),
            maybe_applied: false,
        })?;
        let id = path_id(id)?;
        match &found {
            None => found = Some(id.to_owned()),
            Some(first) if first == id => {}
            Some(_) => return Ok(Lookup::Ambiguous),
        }
    }
    Ok(found.map_or(Lookup::Missing, Lookup::Found))
}

impl crate::admission::Admitted for VkCloud {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete and the create, each with the
        // read after an unclear answer (`records.rs`).
        crate::bounds::Timing::new(&self.admission)
            .tokens()
            .sections(4, 4)
    }
}

impl Provider for VkCloud {
    fn id(&self) -> ProviderId {
        ProviderId::VkCloud
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Obtains a token (which verifies the credentials) and looks every zone up afresh, in one
    /// listing of the project's zones for all of them.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.authenticate().await?;
                let listed = if zones.is_empty() {
                    Vec::new()
                } else {
                    self.api.zones().await?
                };
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone, &listed)?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every zone of the project, in one answer. The identifiers are cached, except for a name
    /// that several zones carry with different identifiers: it is listed, and an operation on
    /// it is `Error::Config`.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let mut ids: BTreeMap<DomainName, Option<String>> = BTreeMap::new();
                for zone in self.api.zones().await? {
                    let (Ok(name), Some(Ok(id))) =
                        (DomainName::parse(&zone.zone), zone.id().map(path_id))
                    else {
                        continue;
                    };
                    ids.entry(name)
                        .and_modify(|seen| {
                            if seen.as_deref() != Some(id) {
                                *seen = None;
                            }
                        })
                        .or_insert_with(|| Some(id.to_owned()));
                }
                for (name, id) in &ids {
                    match id {
                        Some(id) => self.zones.insert(name, id),
                        None => self.zones.forget(name),
                    }
                }
                Ok(ids.into_keys().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the zone, one listing per type, grouped into rrsets.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone))
            .await
    }

    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .observe(self, || rrsets::get_per_record(self, zone, name, rtype))
            .await
    }

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        Call::set_rrset(zone, rrset)
            .observe(self, || rrsets::set_per_record(self, zone, rrset, expect))
            .await
    }

    async fn delete_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        expect: Expect<'_>,
    ) -> Result<DeleteOutcome, Error> {
        Call::delete_rrset(zone, name, rtype)
            .observe(self, || {
                rrsets::delete_per_record(self, zone, name, rtype, expect)
            })
            .await
    }

    async fn add_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
        ttl: Option<RrsetTtl>,
    ) -> Result<AddOutcome, Error> {
        let op = Op::new(self);
        Call::add_txt_value(zone, name)
            .observe(self, || values::add_per_record(&op, zone, name, value, ttl))
            .await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        let op = Op::new(self);
        Call::remove_txt_value(zone, name)
            .observe(self, || values::remove_per_record(&op, zone, name, value))
            .await
    }

    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: crate::record::TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .joined(self, txt, || Provider::list_rrsets(self, zone))
            .await
    }

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: crate::record::TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .joined(self, txt, || Provider::get_rrset(self, zone, name, rtype))
            .await
    }

    /// The SOA fields of the zone (`GET /v2/dns/{DnsUuid}`, `soa.rs`): MNAME
    /// (`soa_primary_dns`), RNAME (`soa_admin_email` as a name), SERIAL, REFRESH, RETRY, EXPIRE
    /// and MINIMUM (`soa_ttl`). The TTL of the SOA rrset (no member) is `None`.
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(self, zone))
            .await
    }

    /// Changes RNAME, the one SOA field the API's update carries (`PUT /v2/dns/{DnsUuid}` with
    /// `soa_admin_email`), as an e-mail address: the first label is the local part.
    async fn update_soa(
        &self,
        zone: &DomainName,
        update: &crate::record::SoaFields,
    ) -> Result<SetOutcome, Error> {
        Call::update_soa(zone)
            .observe(self, || crate::soa::update_soa(self, zone, update))
            .await
    }
}

/// Whether the listed zone `listed` is `zone`.
fn is_zone(listed: &Zone, zone: &DomainName) -> bool {
    DomainName::parse(&listed.zone).is_ok_and(|name| &name == zone)
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`VkCloud::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<VkCloud, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    VkCloud::new(settings, credentials, ctx)
}
