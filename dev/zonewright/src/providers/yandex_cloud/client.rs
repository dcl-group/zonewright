//! The Yandex Cloud client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation. The layout of the module is that of `selectel_v2` (see its `client.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::crypto::{KeyError, Ps256Key};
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
use crate::record::{RecordType, RrSet, RrsetTtl, Txt, TxtBoundaries};
use crate::redact::Detail;
use crate::{rrsets, values};

use super::api::{self, Api, Endpoints};
use super::config::{self, DEFAULT_POLL_MS, YandexCloudConfig, YandexCloudCredentials};

/// Why a zone is not found when the folder holds it as a private zone only.
const ONLY_PRIVATE: &str = "the folder holds this zone as a private zone only";

/// Why a zone is not usable when the folder holds two public zones of its name.
///
/// Observed against the live API of Yandex Cloud on 2026-12-08 (standard probe `zone dup`,
/// plain requests): a second public zone of a name the folder already holds is refused, `400`,
/// code 9, `Public Zone "<name>" is occupied`, while a private zone of that name is created and
/// listed next to the public one. So one folder does not hold two public zones of a name; the
/// answer is kept for a listing that would show them, and is tested against the mock only.
const AMBIGUOUS: &str =
    "the folder holds more than one public zone of this name; set its ID in zone_ids";

/// Why a zone with a configured ID is not found.
const CONFIGURED_MISSING: &str = "the zone ID configured in zone_ids for this zone was not found";

/// Why a zone is not found without a folder.
const NOT_CONFIGURED: &str = "the zone is not in zone_ids, and no folder_id is configured";

/// The Yandex Cloud DNS client.
///
/// Authenticates with a service account's authorized key: a PS256-signed JWT is exchanged for an
/// IAM token, which is sent as a bearer token and renewed every 50 minutes at the latest. The
/// native unit is the record set, addressed by name and type and changed with the provider's
/// strict call, which refuses a write when the set changed after the client read it: a TXT
/// value operation never overwrites another writer's change, inside this process or outside it
/// (`ValueGuarantee::Conditional`), and a record-level write is conditional on the set it read
/// (`Preconditions::Atomic`). Writes complete through a provider-side operation; the client polls
/// it unless the answer to the write already states it done, as every answer of the live API
/// observed on 2026-12-06 did.
///
/// Zones are the public zones of the configured folder, or the zones whose IDs are configured.
/// Zone identifiers are cached for the life of the client; a stale one is detected and resolved
/// again.
pub struct YandexCloud {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: YandexCloudConfig,
    /// The APIs.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new rrset.
    pub(super) ttl: u32,
    /// The folder whose public zones are looked up.
    folder: Option<String>,
    /// Configured zone IDs.
    configured: BTreeMap<DomainName, String>,
}

impl fmt::Debug for YandexCloud {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("YandexCloud")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl YandexCloud {
    /// Builds the client. Validates the settings and the credentials, and parses the private
    /// key; makes no request.
    pub fn new(
        config: YandexCloudConfig,
        credentials: YandexCloudCredentials,
        ctx: &Context,
    ) -> Result<YandexCloud, Error> {
        let settings = config.validate(ctx)?;
        let key = credentials.authorized_key;
        if key.id.expose_secret().is_empty() {
            return Err(config::config("authorized_key.id must not be empty"));
        }
        if key.service_account_id.expose_secret().is_empty() {
            return Err(config::config(
                "authorized_key.service_account_id must not be empty",
            ));
        }
        // The key's errors carry no input; each maps to a fixed text.
        let signing_key =
            Ps256Key::from_pem(key.private_key.expose_secret()).map_err(|e| match e {
                KeyError::UnsupportedKey => config::config(
                    "authorized_key.private_key is not an RSA private key of 2048 to 8192 bits",
                ),
                _ => config::config(
                    "authorized_key.private_key is not a PEM document with a PRIVATE KEY or RSA \
                     PRIVATE KEY section",
                ),
            })?;
        // The private key is not registered with the scrubber: it is never sent (design section
        // 5.5). The two identifiers are, and every signed JWT and issued token at run time.
        let http = Http::builder(ctx, ProviderId::YandexCloud)
            .endpoint(&settings.dns)
            .endpoint(&settings.iam)
            .endpoint(&settings.operation)
            .secret(key.id.expose_secret())
            .secret(key.service_account_id.expose_secret())
            .message(api::error_message)
            .code(api::error_code)
            .not_rate_limit(api::quota_exceeded)
            .build()?;
        let api = Api::new(
            http,
            Endpoints {
                dns: settings.dns,
                iam: settings.iam,
                operation: settings.operation,
            },
            signing_key,
            key.id,
            key.service_account_id,
            poll_interval(Some(config.operation_poll_ms), DEFAULT_POLL_MS),
        );
        Ok(YandexCloud {
            admission: crate::admission::Admission::new(ctx),
            api,
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            folder: settings.folder,
            configured: settings.zones,
            config,
        })
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`; a name
    /// held by more than one public zone of the folder is `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.find_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing(_) => Err(Error::zone_not_found(zone.clone())),
            Lookup::Ambiguous => Err(config::config(AMBIGUOUS)),
        }
    }

    /// Looks the zone up (design section 11.3): by its configured ID, verified against its name;
    /// otherwise among the zones of the folder, where only a public zone of that name is used.
    // Source: https://yandex.cloud/en/docs/dns/api-ref/DnsZone/list (`zone`, the DNS suffix;
    // `publicVisibility` and `privateVisibility`); lego yandexcloud.go:126-130 compares
    // `zone.GetZone()` with the absolute zone name.
    async fn find_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        self.find_zone_in(zone, &mut None).await
    }

    /// [`YandexCloud::find_zone`] with the folder's listing taken from `listing` when it holds
    /// one, and kept there when this lookup had to fetch it, so that `check` lists the folder
    /// once for all the zones it is given.
    async fn find_zone_in(
        &self,
        zone: &DomainName,
        listing: &mut Option<Vec<api::Zone>>,
    ) -> Result<Lookup, Error> {
        if let Some(id) = self.configured.get(zone) {
            return match self.api.zone(id).await? {
                Some(found) if found.zone_name().as_ref() == Some(zone) => {
                    Ok(Lookup::Found(id.clone()))
                }
                Some(_) => Err(config::config(
                    "a zone ID configured in zone_ids belongs to a zone of another name",
                )),
                None => Ok(Lookup::Missing(Some(CONFIGURED_MISSING))),
            };
        }
        let Some(folder) = &self.folder else {
            return Ok(Lookup::Missing(Some(NOT_CONFIGURED)));
        };
        // An entry whose identifier an earlier entry had is the same zone listed again (a
        // token-paged listing can return a zone on two pages when the set of zones changes
        // between the requests) and is left out: only different identifiers are several zones.
        let listed = match listing {
            Some(listed) => listed,
            None => listing.insert(self.api.zones(folder).await?),
        };
        let mut seen = BTreeSet::new();
        let named: Vec<&api::Zone> = listed
            .iter()
            .filter(|z| z.zone_name().as_ref() == Some(zone))
            .filter(|z| seen.insert(z.id.clone()))
            .collect();
        let public: Vec<&api::Zone> = named.iter().copied().filter(|z| z.is_public()).collect();
        match public.as_slice() {
            [] if named.is_empty() => Ok(Lookup::Missing(None)),
            [] => Ok(Lookup::Missing(Some(ONLY_PRIVATE))),
            [only] => Ok(Lookup::Found(path_id(&only.id)?.to_owned())),
            _ => Ok(Lookup::Ambiguous),
        }
    }

    async fn check_zone(
        &self,
        zone: &DomainName,
        listing: &mut Option<Vec<api::Zone>>,
    ) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match self.find_zone_in(zone, listing).await? {
            Lookup::Found(id) => {
                self.zones.insert(zone, &id);
                ZoneCheck::new(zone.clone(), true, None)
            }
            Lookup::Missing(detail) => {
                ZoneCheck::new(zone.clone(), false, detail.map(Detail::constant))
            }
            Lookup::Ambiguous => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(AMBIGUOUS)))
            }
        })
    }
}

/// What a lookup by name found.
enum Lookup {
    Found(String),
    Missing(Option<&'static str>),
    Ambiguous,
}

impl crate::admission::Admitted for YandexCloud {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // No settling section: the token exchanges do not reach the bound after a stop.
        crate::bounds::Timing::new(&self.admission).tokens()
    }
}

impl Provider for YandexCloud {
    fn id(&self) -> ProviderId {
        ProviderId::YandexCloud
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Exchanges a newly signed JWT for a new token (which verifies the key) and looks every
    /// zone up afresh: a zone of `zone_ids` by its ID, the others in one listing of the folder.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.authenticate().await?;
                // The folder is listed once, by the first zone without a configured ID.
                let mut listing = None;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone, &mut listing).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// The public zones of the folder, all pages, and the zones of `zone_ids` whose ID matches
    /// their name. A name held by more than one public zone of the folder is listed once and not
    /// cached. The identifiers are cached.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let mut found: BTreeMap<DomainName, Vec<String>> = BTreeMap::new();
                // Names seen that the lookup of an operation would not resolve.
                let mut unlisted: BTreeSet<DomainName> = BTreeSet::new();
                if let Some(folder) = &self.folder {
                    for zone in self.api.zones(folder).await? {
                        if !zone.is_public() {
                            // A name only private zones carry is one the lookup refuses.
                            if let Some(name) = zone.zone_name() {
                                unlisted.insert(name);
                            }
                            continue;
                        }
                        let (Some(name), Ok(id)) = (zone.zone_name(), path_id(&zone.id)) else {
                            continue;
                        };
                        // A zone the listing repeats is one zone.
                        let ids = found.entry(name).or_default();
                        if !ids.iter().any(|known| known == id) {
                            ids.push(id.to_owned());
                        }
                    }
                }
                for (name, id) in &self.configured {
                    if let Some(zone) = self.api.zone(id).await?
                        && zone.zone_name().as_ref() == Some(name)
                    {
                        // A configured ID is the one used, whatever the folder holds.
                        found.insert(name.clone(), vec![id.clone()]);
                    } else {
                        // The lookup decides a configured name by its configured ID alone
                        // and refuses it here; a zone of the folder does not stand in.
                        found.remove(name);
                        unlisted.insert(name.clone());
                    }
                }
                for name in &unlisted {
                    if !found.contains_key(name) {
                        self.zones.forget(name);
                    }
                }
                let mut names = BTreeSet::new();
                for (name, ids) in found {
                    // A name several zones carry now loses an identifier cached before, so
                    // that no operation on it goes to one of them (design section 3.8).
                    if let [id] = ids.as_slice() {
                        self.zones.insert(&name, id);
                    } else {
                        self.zones.forget(&name);
                    }
                    names.insert(name);
                }
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record set of the zone, all pages. Record sets of types outside the record-level
    /// type list are listed too; what the model cannot hold is in `skipped`.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone, TxtBoundaries::Joined))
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

    /// Every record set of the zone, TXT records in the reading `txt`; the kept reading as the
    /// client's `records.rs` describes it ("TXT records in the kept reading").
    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone, txt))
            .await
    }

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                rrsets::get_whole_set_with(self, zone, name, rtype, txt)
            })
            .await
    }

    /// The SOA record set of the zone: its seven fields and its TTL (`soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(self, zone))
            .await
    }

    /// The fields `update` names, in one strict `updateRecordSets` that deletes the SOA set as
    /// read and adds the new one (`soa.rs`). The provider never moves the serial: an application
    /// that serves secondaries names it.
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

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`YandexCloud::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<YandexCloud, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    YandexCloud::new(settings, credentials, ctx)
}
