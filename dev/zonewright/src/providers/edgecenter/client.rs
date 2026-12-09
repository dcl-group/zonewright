//! The EdgeCenter client: construction, `Debug` and the [`Provider`] implementation. The API,
//! the record content, the record layer and the value layer are shared with the Gcore client:
//! EdgeCenter's API is a fork of Gcore's (`providers::gcore_shared`). This module holds what is
//! EdgeCenter's own: the metadata, the configuration, the request spacing and the provider's
//! answers where the two specifications differ.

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
use super::config::{self, EdgeCenterConfig, EdgeCenterCredentials};

/// EdgeCenter's identity for the shared code.
static FLAVOR: Flavor = Flavor {
    provider: ProviderId::EdgeCenter,
    capabilities: &super::meta::META.capabilities,
    // Gcore's escapes (observed on 2026-12-07) are not assumed to hold here: EdgeCenter's API was
    // not observed, and only plain strings are written (the shared `content.rs`).
    txt: TxtForm::Plain,
    // Source: the EdgeCenter spec, `InputZone` (`contact`, `enabled`, `expiry`, `idn_name`,
    // `meta`, `name`, `nx_ttl`, `primary_server`, `refresh`, `retry`, `serial`; `name` required,
    // and `idn_name` in the copy the client was written from, not in the current
    // `swagger-en.yaml` (the review of 0.5.0, N3); resent as read either way).
    zone_input: &[
        "contact",
        "enabled",
        "expiry",
        "idn_name",
        "meta",
        "name",
        "nx_ttl",
        "primary_server",
        "refresh",
        "retry",
        "serial",
    ],
    // Gcore's observations of its zone settings (2026-12-09) are not assumed to hold here:
    // EdgeCenter's API was not observed (the shared `soa.rs`).
    soa: SoaForm::Documented,
};

/// The EdgeCenter DNS client (DNS API v2).
///
/// Authenticates with a permanent API token in `Authorization: APIKey <token>`, and spaces its
/// requests by `min_request_interval_ms` (the API allows 4 per second). The native unit
/// is the rrset, addressed by zone name, owner name and type, and replaced whole: record-level
/// writes and TXT value operations read the rrset and write it back, under the per-name lock of
/// the [`Context`]. A writer outside this process that changes the same rrset between that read
/// and that write can lose its change (`Preconditions::ReadThenWrite`,
/// `ValueGuarantee::ReadThenWrite`). An rrset that selects its answers per query (filters,
/// rrset metadata) is never written; disabled records and per-record metadata are kept.
///
/// The zone name is the key of every path, so there are no zone identifiers to cache.
pub struct EdgeCenter {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: EdgeCenterConfig,
    core: Core,
}

impl fmt::Debug for EdgeCenter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("EdgeCenter")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl EdgeCenter {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: EdgeCenterConfig,
        credentials: EdgeCenterCredentials,
        ctx: &Context,
    ) -> Result<EdgeCenter, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("api_token must not be empty"),
                maybe_applied: false,
            });
        }
        // Source: the Swagger document, `securityDefinitions.APIKey` (`in: header`, `name:
        // Authorization`, "Authorization: APIKey eyJ0eXAiOiJKV"); the SDK client.go:23,53; lego
        // providers/dns/internal/gcore/internal/client.go (`tokenTypeHeader = "APIKey"`).
        let http = Http::builder(ctx, ProviderId::EdgeCenter)
            .endpoint(&settings.api)
            .auth_header("api_token", AUTHORIZATION, "APIKey ", token)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .message(error_message)
            .pacing(settings.interval)
            .build()?;
        Ok(EdgeCenter {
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

impl crate::admission::Admitted for EdgeCenter {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        crate::bounds::Timing::new(&self.admission).paced(std::time::Duration::from_millis(
            self.config.min_request_interval_ms,
        ))
    }
}

impl Provider for EdgeCenter {
    fn id(&self) -> ProviderId {
        ProviderId::EdgeCenter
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

    /// Every rrset of the zone, all pages, the provider's NS and SOA included. Rrsets of types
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

    /// The SOA fields of the zone's settings (`GET /v2/zones/{name}`): MNAME
    /// (`primary_server`), SERIAL, REFRESH, RETRY, EXPIRE (`expiry`) and MINIMUM (`nx_ttl`).
    /// RNAME (`contact`, whose form is not established) and the TTL of the SOA rrset (no such
    /// member) are `None`.
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(&self.core, zone))
            .await
    }

    /// Changes MNAME, SERIAL, REFRESH, RETRY, EXPIRE or MINIMUM through the zone's settings
    /// (`PUT /v2/zones/{name}` with every input member as read and the named fields changed;
    /// the serial only when named). Whether the plan lets the primary name server be edited is
    /// the provider's (`can_edit_primary_ns`): a refusal is `Error::Rejected`, a value the
    /// provider kept is found by the read after the write.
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
/// [`EdgeCenter::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<EdgeCenter, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    EdgeCenter::new(settings, credentials, ctx)
}
