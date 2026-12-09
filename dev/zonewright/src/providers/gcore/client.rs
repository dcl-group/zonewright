//! The Gcore client: construction, `Debug` and the [`Provider`] implementation. The API, the
//! record content, the record layer and the value layer are shared with the EdgeCenter client,
//! whose API is a fork of this one (`providers::gcore_shared`); this module holds what is
//! Gcore's own: the metadata, the configuration and the provider's answers where the two
//! specifications differ.

use std::fmt;

use reqwest::header::AUTHORIZATION;
use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::Http;
use crate::id::ProviderId;
use crate::name::DomainName;
use crate::operation::Call;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneInfo,
    ZoneListing,
};
use crate::providers::stored;
use crate::record::{RecordType, RrSet, RrsetTtl, Txt};
use crate::redact::Detail;
use crate::{rrsets, values};

use super::super::gcore_shared::{Core, Flavor, SoaForm, TxtForm, error_message};
use super::config::{self, GcoreConfig, GcoreCredentials};

/// Gcore's identity for the shared code.
static FLAVOR: Flavor = Flavor {
    provider: ProviderId::Gcore,
    capabilities: &super::meta::META.capabilities,
    // Escapes as observed against the live API on 2026-12-07 (the shared `content.rs`).
    txt: TxtForm::Escaped,
    // Source: the Gcore spec, `InputZone` (`contact`, `enabled`, `expiry`, `meta`, `name`,
    // `nx_ttl`, `primary_server`, `refresh`, `retry`, `serial`; `name` required).
    zone_input: &[
        "contact",
        "enabled",
        "expiry",
        "meta",
        "name",
        "nx_ttl",
        "primary_server",
        "refresh",
        "retry",
        "serial",
    ],
    // The zone's settings as observed against the live API on 2026-12-09 in a throwaway zone
    // (the shared `soa.rs`).
    soa: SoaForm::GcoreObserved,
};

/// The Gcore Managed DNS client (DNS API v2).
///
/// Authenticates with a permanent API token in `Authorization: APIKey <token>`. The native unit
/// is the rrset, addressed by zone name, owner name and type, and replaced whole: record-level
/// writes and TXT value operations read the rrset and write it back, under the per-name lock of
/// the [`Context`]. A writer outside this process that changes the same rrset between that read
/// and that write can lose its change (`Preconditions::ReadThenWrite`,
/// `ValueGuarantee::ReadThenWrite`). An rrset that selects its answers per query (pickers,
/// rrset metadata) is never written; disabled records and per-record metadata are kept.
///
/// The NS rrset at the zone apex is written by `set_rrset` under `Expect::Matches` only; the
/// provider takes any set, also one without its own name servers, and the crate does not compare
/// it with the parent's delegation: a wrong set can make the zone unreachable.
///
/// The zone name is the key of every path, so there are no zone identifiers to cache.
pub struct Gcore {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: GcoreConfig,
    core: Core,
}

impl fmt::Debug for Gcore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Gcore")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Gcore {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: GcoreConfig,
        credentials: GcoreCredentials,
        ctx: &Context,
    ) -> Result<Gcore, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("api_token must not be empty"),
                maybe_applied: false,
            });
        }
        // Source: https://docs.gcore.com/api-reference/overview ("Authorization: APIKey
        // <token>"); lego providers/dns/internal/gcore/internal/client.go (`tokenTypeHeader =
        // "APIKey"`); dns-update `providers/gcore.rs` (`format!("APIKey {}", token)`). The
        // OpenAPI's description of the scheme spells it `apikey`; the header name is
        // case-insensitive, and whether the scheme word is too is not stated, so the form the
        // prose and both clients use is sent.
        // Observed against the live API of Gcore on 2026-12-06 (plain reads of a zone): the
        // scheme word was accepted as `APIKey`, `apikey`, `APIKEY`, `Apikey` and `ApiKey`;
        // `Bearer` with the same token was answered `401`.
        let http = Http::builder(ctx, ProviderId::Gcore)
            .endpoint(&settings.api)
            .auth_header("api_token", AUTHORIZATION, "APIKey ", token)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .message(error_message)
            .build()?;
        Ok(Gcore {
            admission: crate::admission::Admission::new(ctx),
            core: Core::new(
                &FLAVOR,
                http,
                settings.api,
                ctx.locks().clone(),
                settings.ttl,
            ),
            config,
        })
    }
}

impl crate::admission::Admitted for Gcore {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // Unpaced, no token exchange, no settling section: a stop returns within the
        // attempt in flight.
        crate::bounds::Timing::new(&self.admission)
    }
}

impl Provider for Gcore {
    fn id(&self) -> ProviderId {
        ProviderId::Gcore
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Reads one page of the zone listing, which exercises the token on every call, and looks
    /// every zone up afresh. A disabled zone is reported as found, with a remark.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || self.core.check(&zones))
            .await
    }

    /// Every zone of the account, all pages.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || self.core.list_zones())
            .await
    }

    /// Every rrset of the zone, all pages, the provider's NS included (Gcore's API lists no SOA,
    /// observed on 2026-12-07). Rrsets of types
    /// outside the record-level type list are listed too; dynamic rrsets and what the model
    /// cannot hold are in `skipped`.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.core.list_zone(zone))
            .await
    }

    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                rrsets::get_whole_set(&self.core, zone, name, rtype)
            })
            .await
    }

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        Call::set_rrset(zone, rrset)
            .observe(self, || {
                rrsets::set_whole_set(&self.core, zone, rrset, expect)
            })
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
                rrsets::delete_whole_set(&self.core, zone, name, rtype, expect)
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
            .observe(self, || {
                values::add_whole_set(&self.core, zone, name, value, ttl)
            })
            .await
    }

    async fn remove_txt_value(
        &self,
        zone: &DomainName,
        name: &DomainName,
        value: &Txt,
    ) -> Result<RemoveOutcome, Error> {
        Call::remove_txt_value(zone, name)
            .observe(self, || {
                values::remove_whole_set(&self.core, zone, name, value)
            })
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

    /// The SOA from the zone's settings (`GET /v2/zones/{name}`): MNAME (`primary_server`),
    /// RNAME (`contact`, an e-mail address of the observed form only, else `None`), the serial,
    /// REFRESH, RETRY, EXPIRE (`expiry`) and MINIMUM (`nx_ttl`), and the TTL of the SOA rrset,
    /// which is `nx_ttl` as well (observed against the live API on 2026-12-09; the shared
    /// `soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(&self.core, zone))
            .await
    }

    /// Changes REFRESH, RETRY and EXPIRE, and MINIMUM and the TTL of the SOA rrset together
    /// (one member, `nx_ttl`, sets both: an update names both with one value from 1 to 3600, or
    /// neither; anything else is `Error::InvalidInput` before any request). A REFRESH of 0,
    /// which the provider replaces by its default, is refused before any request. The `PUT` of
    /// the zone resends every member as read, because the provider resets a member it leaves
    /// out; the provider sets the serial to the current Unix time with it (the shared
    /// `soa.rs`).
    async fn update_soa(
        &self,
        zone: &DomainName,
        update: &crate::record::SoaFields,
    ) -> Result<SetOutcome, Error> {
        Call::update_soa(zone)
            .observe(self, || crate::soa::update_soa(&self.core, zone, update))
            .await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`Gcore::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Gcore, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Gcore::new(settings, credentials, ctx)
}
