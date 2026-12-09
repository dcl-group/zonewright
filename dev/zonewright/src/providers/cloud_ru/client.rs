//! The Cloud.ru client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation. The layout of the module is described in `providers/selectel_v2/client.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::{Http, ZoneCache, path_id, poll_interval};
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
use crate::rrsets;
use crate::values;

use super::api::{self, Api, Zone};
use super::config::{self, CloudRuConfig, CloudRuCredentials, DEFAULT_POLL_MS};

/// Why a zone that exists cannot be used.
const ZONE_READ_ONLY: &str = "the zone is read-only at the provider";

/// Why a zone is not usable when the project has more than one zone of its name. No setting
/// selects a zone.
const AMBIGUOUS: &str = "the project has more than one public zone of this name and the client \
                         does not choose between them; only one zone of the project may carry \
                         the name";

/// The Cloud.ru Evolution DNS client (public zones).
///
/// Authenticates with an access key, exchanged for a bearer token that lives one hour. The
/// service keeps one record per name and type, holding all values of that name and type, and
/// replaces its values whole with no condition: TXT value operations and record-level writes
/// read the record, read it again immediately before the write and refuse with
/// `Error::Conflict` if it changed, then write the values back whole, under the per-name lock of
/// the [`Context`]. A writer outside this process that changes the record between that second
/// read and the write can lose its change (`ValueGuarantee::ReadThenWrite`,
/// `Preconditions::ReadThenWrite`). Every write completes through a provider-side operation that
/// the client polls.
///
/// Zone identifiers are cached for the life of the client; a stale one is detected and resolved
/// again. A record listing reads the whole zone; the service allows 500 records per zone by
/// default, so that is a few pages of 100.
pub struct CloudRu {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: CloudRuConfig,
    /// The API.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record.
    pub(super) ttl: u32,
}

impl fmt::Debug for CloudRu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key ID is registered with the scrubber like a secret, so it is left out here.
        f.debug_struct("CloudRu")
            .field("project_id", &self.config.project_id)
            .field("ttl", &self.config.ttl)
            .field("operation_poll_ms", &self.config.operation_poll_ms)
            .field("dns_url", &self.config.dns_url)
            .field("iam_url", &self.config.iam_url)
            .finish_non_exhaustive()
    }
}

impl CloudRu {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: CloudRuConfig,
        credentials: CloudRuCredentials,
        ctx: &Context,
    ) -> Result<CloudRu, Error> {
        let settings = config.validate(ctx)?;
        if credentials.is_empty() {
            return Err(config::config("secret must not be empty"));
        }
        let secret = credentials.secret;
        let http = Http::builder(ctx, ProviderId::CloudRu)
            .endpoint(&settings.dns)
            .endpoint(&settings.iam)
            .secret(secret.expose_secret())
            .secret(&config.key_id)
            .message(api::error_message)
            .build()?;
        let api = Api::new(
            http,
            settings.dns,
            &settings.iam,
            config.key_id.clone(),
            secret,
            poll_interval(Some(config.operation_poll_ms), DEFAULT_POLL_MS),
        );
        Ok(CloudRu {
            admission: crate::admission::Admission::new(ctx),
            api,
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`, a
    /// read-only one `Error::Rejected`, and a name that two zones of the project carry
    /// `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.find_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            Lookup::Ambiguous => Err(config::config(AMBIGUOUS)),
            Lookup::ReadOnly => Err(Error::Rejected {
                reason: None,
                status: None,
                detail: Detail::constant(ZONE_READ_ONLY),
                code: None,
                maybe_applied: false,
            }),
        }
    }

    /// Looks the zone up by name in the project's listing: there is no endpoint for one zone by
    /// name, and the listing's filter is not used (see `Api::zones`). Two zones of the project
    /// with the name are ambiguous: the client cannot tell which one holds the records, and
    /// never takes the first. A zone the listing repeats is one zone ([`distinct`]).
    async fn find_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        let zones = self.api.zones(&self.config.project_id).await?;
        self.match_zone(&zones, zone)
    }

    /// The rule of [`CloudRu::find_zone`] over a listing of the project's zones, so that
    /// `check` lists the zones once for all the zones it is given.
    fn match_zone(&self, zones: &[Zone], zone: &DomainName) -> Result<Lookup, Error> {
        let mut named = distinct(
            zones
                .iter()
                .filter(|z| self.own(z) && z.name().as_ref() == Some(zone)),
        );
        let Some(found) = named.next() else {
            return Ok(Lookup::Missing);
        };
        if named.next().is_some() {
            return Ok(Lookup::Ambiguous);
        }
        if found.read_only {
            return Ok(Lookup::ReadOnly);
        }
        let id = found.id.as_deref().unwrap_or_default();
        Ok(Lookup::Found(path_id(id)?.to_owned()))
    }

    /// True unless the zone states another project than the configured one.
    fn own(&self, zone: &Zone) -> bool {
        zone.project_id
            .as_deref()
            .is_none_or(|p| p == self.config.project_id)
    }

    /// Looks the zone up afresh and reads its records once, which proves that the token may
    /// read them.
    async fn check_zone(&self, zone: &DomainName, listed: &[Zone]) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match self.match_zone(listed, zone)? {
            Lookup::Found(id) => match self.api.records(zone, &id).await {
                Ok(_) => {
                    self.zones.insert(zone, &id);
                    ZoneCheck::new(zone.clone(), true, None)
                }
                Err(Error::ZoneNotFound { .. }) => ZoneCheck::new(zone.clone(), false, None),
                Err(e) => return Err(e),
            },
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::ReadOnly => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(ZONE_READ_ONLY)))
            }
            Lookup::Ambiguous => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(AMBIGUOUS)))
            }
        })
    }
}

/// The zones of `zones` that are different zones: an entry whose identifier an earlier entry
/// had is the same zone listed again (a token-paged listing can return a zone on two pages
/// when the set of zones changes between the requests) and is left out. Only different
/// identifiers are several zones, as in the VK Cloud, Cloudflare and Selectel clients. An entry
/// without an identifier cannot be recognized as a repeat and counts by itself.
fn distinct<'a>(zones: impl Iterator<Item = &'a Zone>) -> impl Iterator<Item = &'a Zone> {
    let mut seen = BTreeSet::new();
    zones.filter(move |z| z.id.as_deref().is_none_or(|id| seen.insert(id)))
}

/// What a lookup by name found.
enum Lookup {
    /// The one zone of the name.
    Found(String),
    /// No zone of the name.
    Missing,
    /// The one zone of the name is read-only.
    ReadOnly,
    /// Two or more zones of the project carry the name.
    Ambiguous,
}

impl crate::admission::Admitted for CloudRu {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // No settling section: the token exchanges do not reach the bound after a stop.
        crate::bounds::Timing::new(&self.admission).tokens()
    }
}

impl Provider for CloudRu {
    fn id(&self) -> ProviderId {
        ProviderId::CloudRu
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Exchanges the access key for a new token (which verifies it), then looks every zone up
    /// afresh, in one listing of the project's zones for all of them, and reads its records.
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
                    self.api.zones(&self.config.project_id).await?
                };
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone, &listed).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every public zone of the configured project that is not read-only, all pages. The
    /// identifiers are cached.
    ///
    /// A name that two zones of the project carry is listed, but its identifier is not cached:
    /// an operation on it looks it up and fails with `Error::Config`. A zone the listing
    /// repeats under one identifier is one zone. A name whose identifier was cached before and
    /// that is now ambiguous or read-only loses that identifier, so that no operation on it
    /// goes on with it (design section 3.8).
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let zones = self.api.zones(&self.config.project_id).await?;
                let mut by_name: BTreeMap<DomainName, Vec<&Zone>> = BTreeMap::new();
                for zone in zones.iter().filter(|z| self.own(z)) {
                    if let Some(name) = zone.name() {
                        by_name.entry(name).or_default().push(zone);
                    }
                }
                let mut names = BTreeSet::new();
                for (name, named) in by_name {
                    let carriers: Vec<&Zone> = distinct(named.into_iter()).collect();
                    let usable = |z: &&Zone| {
                        !z.read_only && z.id.as_deref().map(path_id).is_some_and(|r| r.is_ok())
                    };
                    if carriers.iter().any(usable) {
                        names.insert(name.clone());
                    }
                    // The same rule as `find_zone`: one zone of the name, and not read-only.
                    let single = match carriers.as_slice() {
                        [only] if !only.read_only => {
                            only.id.as_deref().map(path_id).and_then(Result::ok)
                        }
                        _ => None,
                    };
                    match single {
                        Some(id) => self.zones.insert(&name, id),
                        None => self.zones.forget(&name),
                    }
                }
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the zone, all pages (see `records.rs`).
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
            .observe(self, || rrsets::get_whole_set(self, zone, name, rtype))
            .await
    }

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        Call::set_rrset(zone, rrset)
            .observe(self, || rrsets::set_whole_set(self, zone, rrset, expect))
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
                rrsets::delete_whole_set(self, zone, name, rtype, expect)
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
        Call::add_txt_value(zone, name)
            .observe(self, || values::add_whole_set(self, zone, name, value, ttl))
            .await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        Call::remove_txt_value(zone, name)
            .observe(self, || values::remove_whole_set(self, zone, name, value))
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

    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone).unsupported(self).await
    }

    async fn update_soa(
        &self,
        zone: &DomainName,
        update: &crate::record::SoaFields,
    ) -> Result<SetOutcome, Error> {
        let _ = update;
        Call::update_soa(zone).unsupported(self).await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`CloudRu::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<CloudRu, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    CloudRu::new(settings, credentials, ctx)
}
