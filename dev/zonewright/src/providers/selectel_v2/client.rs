//! The Selectel v2 client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation.
//!
//! # Layout of a provider module
//!
//! Every provider module follows this layout; this one is the model.
//!
//! - `mod.rs`: the module's rustdoc and re-exports. The metadata is compiled in every build;
//!   everything else behind the provider's cargo feature.
//! - `meta.rs`: `META`, the static metadata: settings and credentials keys, defaults, and the
//!   capabilities, switched on exactly for what the client implements.
//! - `config.rs`: the public `…Config` (settings) and `…Credentials` types, their defaults,
//!   `validate` (everything that can be checked without the network, error texts naming keys,
//!   never values) and `STORED_FORM`, what the shared parser of the two JSON objects
//!   (`providers/stored.rs`) needs to know for `from_json`.
//! - `api.rs`: the provider's HTTP API and nothing else: endpoint constants, wire types, one
//!   function per endpoint, paging, the error-message extractor and the mapping of statuses the
//!   transport leaves to the client. Every fact carries its source.
//! - `rrset.rs`: the provider's native unit as both layers use it (read one by name and type,
//!   create, update, delete), with the rules for each answer, on top of `api.rs`.
//! - `records.rs`: the record-level operations: the mapping between the API's content text and
//!   `RecordData`, the implementation of one shape of the record layer (`crate::rrsets`), and the
//!   zone listing.
//! - `txt.rs`: the TXT value operations: the provider's TXT dialect and the implementation of
//!   one shape of the value layer (`crate::values`).
//! - `client.rs` (this file): the client type, its constructor and `from_json`, `Debug`,
//!   zone resolution with the zone-ID cache, and `impl Provider`, whose record-level methods call
//!   the record layer and whose TXT methods call the value layer.
//!
//! Tests live in `tests/<id>.rs` against the stateful mock in `dev/mock/src/<id>.rs`.

use std::collections::{BTreeMap, BTreeSet};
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
use crate::record::{SoaFields, TxtBoundaries};
use crate::redact::Detail;
use crate::{rrsets, soa, values};

use super::api::{self, Api, Zone};
use super::config::{self, Project, SelectelV2Config, SelectelV2Credentials};

/// Why a zone that exists cannot be used.
const ZONE_DISABLED: &str = "the zone is disabled at the provider";

/// Why a zone is not usable when the configured project holds more than one zone of its name.
/// No setting selects a zone.
const AMBIGUOUS_OWN: &str = "the configured project holds more than one zone of this name and \
                             the client does not choose between them; only one zone of the \
                             project may carry the name";

/// Why a zone is not usable when the API lists several zones of its name and none of them is
/// known to be the project's.
const AMBIGUOUS_FOREIGN: &str = "the API lists several zones of this name and the client cannot \
                                 tell that one of them belongs to the project of the token; \
                                 configure the project that holds the zone (project_id or \
                                 project_name)";

/// The Selectel DNS v2 client.
///
/// Authenticates with the OpenStack Keystone password exchange, scoped to one project, and
/// sends the token in `X-Auth-Token`. The native unit is the rrset, replaced whole: record-level
/// writes and TXT value operations read the rrset and write it back, under the per-name lock of
/// the [`Context`]. A writer outside this process that changes the same rrset between that read
/// and that write can lose its change (`Preconditions::ReadThenWrite`,
/// `ValueGuarantee::ReadThenWrite`).
///
/// Zone identifiers are cached for the life of the client; a stale one is detected and
/// resolved again. A zone is found by its exact name; of several zones with that name the one
/// of the configured project is used. When that leaves no single zone (the project holds more
/// than one, or the API lists several and none is known to be the project's), every operation
/// on the name is [`Error::Config`] and `check` reports the zone as not found with the reason:
/// the client never picks one of them.
pub struct SelectelV2 {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: SelectelV2Config,
    /// The API.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new rrset.
    pub(super) ttl: u32,
}

impl fmt::Debug for SelectelV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("SelectelV2")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl SelectelV2 {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: SelectelV2Config,
        credentials: SelectelV2Credentials,
        ctx: &Context,
    ) -> Result<SelectelV2, Error> {
        let settings = config.validate(ctx)?;
        let password = &credentials.password;
        if password.expose_secret().is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("password must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::SelectelV2)
            .endpoint(&settings.api)
            .endpoint(&settings.identity)
            // The user name goes out next to the password, and an identity service may quote
            // it back.
            .secret(&config.username)
            .secret(password.expose_secret())
            .message(api::error_message)
            .build()?;
        // A project name is looked up within the account's domain (design section 11.3; the
        // authorization documentation's example scopes by name with the account number as the
        // domain).
        let project = match &settings.project {
            Project::Id(id) => ProjectScope::Id(id),
            Project::Name(name) => ProjectScope::Name {
                name,
                domain: &config.account_id,
            },
        };
        let keystone = Keystone::new(
            &settings.identity,
            &config.username,
            &settings.user_domain,
            project,
            password,
        )?;
        Ok(SelectelV2 {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api, keystone),
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`, a
    /// disabled one `Error::Rejected`, and a name that several zones carry, of which the
    /// configured project holds none or more than one, `Error::Config`.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.find_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            Lookup::Ambiguous(why) => Err(Error::Config {
                detail: Detail::constant(why),
                maybe_applied: false,
            }),
            Lookup::Disabled => Err(Error::Rejected {
                reason: None,
                status: None,
                detail: Detail::constant(ZONE_DISABLED),
                code: None,
                maybe_applied: false,
            }),
        }
    }

    /// The project the token is scoped to: the configured ID, or for a project given by name
    /// the ID the identity service stated for the token. Known once a token was obtained.
    fn own_project(&self) -> Result<String, Error> {
        match &self.config.project_id {
            Some(id) => Ok(id.clone()),
            None => self.api.token_project().ok_or(Error::Protocol {
                detail: Detail::constant(
                    "the identity service did not state the project of the token, so the \
                     zones of the configured project cannot be told from others",
                ),
                maybe_applied: false,
            }),
        }
    }

    /// Looks the zone up by name. There is no endpoint for one zone by name: the listing is
    /// filtered by the name in Unicode and compared exactly, since the filter matches
    /// substrings. Of several zones with the name, the one of the token's project is used:
    /// zones of other projects cannot be changed with this token. When that leaves no single
    /// zone (the project holds more than one of them, or none while the API lists several of
    /// other projects, or the project of the token is not known), the name is ambiguous: the
    /// client never takes "the first one". A single zone of the name is used whatever project
    /// it states, as before: a write to a zone of another project is refused by the API.
    // Source: the OpenAPI has no zone-by-name path (`GET /zones/{zone_id}` only); lego `getZone`
    // (providers/dns/selectelv2/selectelv2.go) converts with `idna.ToUnicode` and compares
    // `zone.Name` with the FQDN.
    async fn find_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        let unicode = zone.to_unicode();
        let filter = unicode.strip_suffix('.').unwrap_or(&unicode);
        let listed = self.api.zones(Some(filter)).await?;
        let named: Vec<&Zone> = listed
            .iter()
            .filter(|z| DomainName::parse(&z.name).is_ok_and(|name| &name == zone))
            .collect();
        // The listing obtained a token, so the project is normally known now.
        let project = self.own_project().ok();
        classify(&named, project.as_deref())
    }

    async fn check_zone(&self, zone: &DomainName) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match self.find_zone(zone).await? {
            Lookup::Found(id) => {
                self.zones.insert(zone, &id);
                ZoneCheck::new(zone.clone(), true, None)
            }
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::Disabled => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(ZONE_DISABLED)))
            }
            Lookup::Ambiguous(why) => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(why)))
            }
        })
    }
}

/// The rule of [`SelectelV2::find_zone`] over the zones a listing holds under one name, so that
/// `list_zones` caches an identifier exactly where an operation's lookup would find one. A zone
/// the listing repeats is one zone: only different identifiers are several. `project` is the
/// project of the token, when it is known.
fn classify(named: &[&Zone], project: Option<&str>) -> Result<Lookup, Error> {
    let mut seen = BTreeSet::new();
    let named: Vec<&Zone> = named
        .iter()
        .copied()
        .filter(|z| seen.insert(z.id.as_str()))
        .collect();
    let own: Vec<&Zone> = named
        .iter()
        .copied()
        .filter(|z| project.is_some() && z.project_id.as_deref() == project)
        .collect();
    let found = match (own.as_slice(), named.as_slice()) {
        ([one], _) => one,
        ([], []) => return Ok(Lookup::Missing),
        ([], [one]) => one,
        ([], _) => return Ok(Lookup::Ambiguous(AMBIGUOUS_FOREIGN)),
        _ => return Ok(Lookup::Ambiguous(AMBIGUOUS_OWN)),
    };
    if found.disabled == Some(true) {
        return Ok(Lookup::Disabled);
    }
    Ok(Lookup::Found(path_id(&found.id)?.to_owned()))
}

/// What a lookup by name found.
enum Lookup {
    /// The one zone to use.
    Found(String),
    /// No zone of the name.
    Missing,
    /// The zone to use is disabled.
    Disabled,
    /// Several zones of the name and no rule that leaves one: the reason.
    Ambiguous(&'static str),
}

impl crate::admission::Admitted for SelectelV2 {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // No settling section: the token exchanges do not reach the bound after a stop.
        crate::bounds::Timing::new(&self.admission).tokens()
    }
}

impl Provider for SelectelV2 {
    fn id(&self) -> ProviderId {
        ProviderId::SelectelV2
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Obtains a token (which verifies the credentials) and looks every zone up afresh. A zone
    /// of another project that the API lists is reported as found; writing to it is
    /// `Error::Forbidden`.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.authenticate().await?;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every enabled zone of the configured project, all pages. Zones of other projects that
    /// the API lists are left out; with a project given by name, its ID is the one the identity
    /// service states for the token. The identifiers are cached.
    ///
    /// An identifier is cached for a listed name only where an operation's lookup of the name
    /// would find it, by the same rule over the same zones, those of other projects included.
    /// A name that several zones carry, of which the project holds none or more than one, is
    /// listed once, but its identifier is not cached: an operation on it looks it up and fails
    /// with `Error::Config`. Every other name of the listing loses an identifier cached before
    /// (a name that is now ambiguous, or whose zone is now disabled), so that no operation
    /// goes on with it (design section 3.8).
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let zones = self.api.zones(None).await?;
                let project = self.own_project()?;
                let mut by_name: BTreeMap<DomainName, Vec<&Zone>> = BTreeMap::new();
                let mut names = BTreeSet::new();
                for zone in &zones {
                    let Ok(name) = DomainName::parse(&zone.name) else {
                        continue;
                    };
                    let foreign = zone
                        .project_id
                        .as_deref()
                        .is_some_and(|owner| owner != project);
                    if !foreign && zone.disabled != Some(true) && path_id(&zone.id).is_ok() {
                        names.insert(name.clone());
                    }
                    by_name.entry(name).or_default().push(zone);
                }
                for (name, named) in &by_name {
                    match classify(named, Some(&project)) {
                        Ok(Lookup::Found(id)) if names.contains(name) => {
                            self.zones.insert(name, &id);
                        }
                        _ => self.zones.forget(name),
                    }
                }
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every rrset of the zone, all pages. An rrset of a type outside the record-level type list
    /// is listed too; what the model cannot hold is in `skipped`.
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

    /// Every rrset of the zone, TXT records in the reading `txt`; the kept reading as the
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

    /// Every field of the SOA record of the zone, as the listing holds it, and its TTL. The SOA
    /// cannot be edited at Selectel (`soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || soa::get_soa(self, zone))
            .await
    }

    /// `Error::Unsupported`: the SOA "cannot be edited" (`soa.rs`).
    async fn update_soa(&self, zone: &DomainName, update: &SoaFields) -> Result<SetOutcome, Error> {
        Call::update_soa(zone)
            .observe(self, || soa::update_soa(self, zone, update))
            .await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`SelectelV2::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<SelectelV2, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    SelectelV2::new(settings, credentials, ctx)
}
