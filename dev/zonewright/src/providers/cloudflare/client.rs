//! The Cloudflare client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation. The layout of a provider module is described in the Selectel v2 client.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::{Http, ZoneCache, path_id};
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

use super::api::{self, Api, Written};
use super::config::{self, CloudflareConfig, CloudflareCredentials};
use super::txt::Op;

/// Why a zone that exists cannot be used.
const ZONE_NOT_ACTIVE: &str = "the zone is not active at the provider";

/// Why a zone is not usable when the token sees more than one active zone of its name. The
/// client has no setting that selects a zone; the token's own grant does.
// Source for the remedy: the token is granted on zones (`meta.rs`, the help of `api_token`).
const AMBIGUOUS: &str = "the token sees more than one active zone of this name and the client \
                         does not choose between them; use a token that is granted on one of \
                         them only";

/// The Cloudflare DNS client (API v4).
///
/// Authenticates with an API token in `Authorization: Bearer`. The native unit is the
/// individual record: TXT value operations create one record per value and delete only the
/// records that hold the value, by identifier, so a writer outside this process cannot lose a
/// value to this client (`ValueGuarantee::PerValue`); a duplicate of a value is possible.
/// Record-level writes read the rrset, then create the missing records and only then delete
/// the surplus ones, under the per-name lock of the [`Context`]; a change by a writer outside
/// this process between that read and the writes is not detected
/// (`Preconditions::ReadThenWrite`).
///
/// Zone identifiers are cached for the life of the client; a stale one is detected and
/// resolved again. A zone is found by its exact name among the zones the token sees, and of
/// several with that name the active one is used; when the listing holds more than one active
/// zone of the name, every operation on the name is [`Error::Config`] and `check` reports the
/// zone as not found with that reason, since the client has no setting that selects a zone. A
/// token granted on one of the zones only resolves it.
pub struct Cloudflare {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: CloudflareConfig,
    /// The API.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new rrset: a number, or the provider's default (automatic).
    pub(super) ttl: RrsetTtl,
}

impl fmt::Debug for Cloudflare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Cloudflare")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Cloudflare {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: CloudflareConfig,
        credentials: CloudflareCredentials,
        ctx: &Context,
    ) -> Result<Cloudflare, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("api_token must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::Cloudflare)
            .endpoint(&settings.api)
            // The value as stored too, in case an API echoes it with its whitespace.
            .secret(raw)
            .bearer("api_token", token)
            .message(api::error_message)
            .code(api::error_code)
            .build()?;
        Ok(Cloudflare {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api),
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`, an
    /// inactive one `Error::Rejected`, and a name that several active zones carry
    /// `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.find_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            Lookup::Ambiguous => Err(Error::Config {
                detail: Detail::constant(AMBIGUOUS),
                maybe_applied: false,
            }),
            Lookup::NotActive => Err(Error::Rejected {
                reason: None,
                status: None,
                detail: Detail::constant(ZONE_NOT_ACTIVE),
                code: None,
                maybe_applied: false,
            }),
        }
    }

    /// Looks the zone up by name and compares the names exactly. Of several zones with the
    /// name, the active one is used: records are served only for an active zone. Two active
    /// zones with different identifiers are ambiguous, never "the first one": nothing in the
    /// listing says which of them the caller means.
    // Source: the schema, `zones_zone.status` (`initializing`, `pending`, `active`, `moved`).
    // No source says that two active zones of one name cannot be listed to one token, so the
    // case is refused rather than assumed away.
    async fn find_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        let named: Vec<api::Zone> = self
            .api
            .zones(Some(zone.without_dot()))
            .await?
            .into_iter()
            .filter(|z| DomainName::parse(&z.name).is_ok_and(|name| &name == zone))
            .collect();
        let mut found: Option<&str> = None;
        for z in named.iter().filter(|z| z.is_active()) {
            let id = path_id(&z.id)?;
            match found {
                None => found = Some(id),
                Some(first) if first == id => {}
                Some(_) => return Ok(Lookup::Ambiguous),
            }
        }
        Ok(match found {
            Some(id) => Lookup::Found(id.to_owned()),
            None if named.is_empty() => Lookup::Missing,
            None => Lookup::NotActive,
        })
    }

    /// The answer to a write made under `zone_id`, with one case told apart: a `403` under an
    /// identifier the zone no longer has is [`Written::NotFound`], the answer of a write whose
    /// zone is gone, so that it ends as `Error::Conflict` (or, for a delete, with a new read)
    /// and not as a refused token.
    // Observed against the live API of Cloudflare on 2026-12-06 (`api.rs`, "Zone
    // identifiers"): a records call under the identifier of a deleted zone, a create included,
    // is answered `403` with code 10000, as a call the token may not make is. The transport
    // returns a `403` as `Error::Forbidden`. A write is refused either way and nothing
    // was applied, so one lookup by name tells the two apart: the same identifier again means
    // the refusal is about the token and stands. The write is not repeated under another
    // identifier: this operation never read that zone (`txt.rs`).
    pub(super) async fn settle(
        &self,
        zone: &DomainName,
        zone_id: &str,
        written: Result<Written, Error>,
    ) -> Result<Written, Error> {
        let Err(refusal @ Error::Forbidden { .. }) = written else {
            return written;
        };
        match self.find_zone(zone).await {
            Ok(Lookup::Found(id)) if id != zone_id => Ok(Written::NotFound),
            Ok(Lookup::Missing) => Ok(Written::NotFound),
            // The same identifier, a zone that is not usable, or a lookup that failed: the
            // refusal is what the caller gets.
            _ => Err(refusal),
        }
    }

    async fn check_zone(&self, zone: &DomainName) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match self.find_zone(zone).await? {
            Lookup::Found(id) => {
                self.zones.insert(zone, &id);
                ZoneCheck::new(zone.clone(), true, None)
            }
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::NotActive => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(ZONE_NOT_ACTIVE)))
            }
            Lookup::Ambiguous => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(AMBIGUOUS)))
            }
        })
    }
}

/// What a lookup by name found.
enum Lookup {
    /// Exactly one active zone.
    Found(String),
    /// No zone of the name.
    Missing,
    /// Zones of the name, none of them active.
    NotActive,
    /// Several active zones of the name with different identifiers.
    Ambiguous,
}

impl crate::admission::Admitted for Cloudflare {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete and the create (or update), each
        // with the zone lookup after a `403` and the read after an unclear answer (`records.rs`).
        crate::bounds::Timing::new(&self.admission).sections(6, 6)
    }
}

impl Provider for Cloudflare {
    fn id(&self) -> ProviderId {
        ProviderId::Cloudflare
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Makes an authenticated request (the token is static, so every call proves it afresh)
    /// and looks every zone up afresh.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.probe().await?;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every active zone the token can see, all pages. The identifiers are cached.
    ///
    /// A name that several active zones carry is listed once, but its identifier is not
    /// cached: an operation on it looks it up and fails with `Error::Config`. A name the
    /// listing holds with no active zone (one that is now pending or moved) is not listed and
    /// loses an identifier cached before, so that no operation goes on with it (design
    /// section 3.8).
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                // `None`: several active zones carry the name under different identifiers.
                let mut ids: BTreeMap<DomainName, Option<String>> = BTreeMap::new();
                let mut unusable = BTreeSet::new();
                for zone in self.api.zones(None).await? {
                    let Ok(name) = DomainName::parse(&zone.name) else {
                        continue;
                    };
                    let id = match path_id(&zone.id) {
                        Ok(id) if zone.is_active() => id,
                        _ => {
                            unusable.insert(name);
                            continue;
                        }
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
                for name in unusable.iter().filter(|name| !ids.contains_key(*name)) {
                    self.zones.forget(name);
                }
                Ok(ids.into_keys().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the zone, all pages, grouped into rrsets. Types outside the record-level
    /// type list are listed too.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || {
                self.list_zone(zone, crate::record::TxtBoundaries::Joined)
            })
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
            .observe(self, || self.list_zone(zone, txt))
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
            .observe(self, || {
                rrsets::get_per_record_with(self, zone, name, rtype, txt)
            })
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
/// [`Cloudflare::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Cloudflare, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Cloudflare::new(settings, credentials, ctx)
}
