//! The Yandex 360 client: construction, `Debug` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API), `txt.rs` (the TXT value
//! operations over one shape of the value layer), `records.rs` (the record-level operations over
//! one shape of the record layer) and this file.
//!
//! The domain's name is the key of every path, so there are no zone identifiers to cache and
//! none to go stale.

use std::collections::BTreeSet;
use std::fmt;

use reqwest::header::AUTHORIZATION;
use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::Http;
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

use super::api::{self, Api, Domain};
use super::config::{self, Yandex360Config, Yandex360Credentials};

/// The Yandex 360 DNS client (`DomainDNSService` of API 360).
///
/// Authenticates with the OAuth token of an application, sent as `Authorization: OAuth`. The
/// native unit is the individual record with an identifier: TXT value operations create one
/// record for the value being added and delete only the records that hold the value being
/// removed, under the per-name lock of the [`Context`]. Values of other writers are never part
/// of a request (`ValueGuarantee::PerValue`); a writer outside this process can at worst cause
/// a duplicate of our own value.
///
/// The record-level operations work on the same records: replacing an rrset creates the missing
/// records before it deletes the surplus ones, after a read and without a condition the provider
/// checks. They cover A, AAAA, CAA, CNAME, MX, NS, SRV and TXT.
///
/// The API refuses a second record with the type, name and value of an existing one, with the
/// answer it gives to any invalid record. The operations read before they create, so they do
/// not send such a record; when another writer creates it between the read and the create, the
/// refusal is followed by a new read and counts as done if the value is there.
///
/// The API requires a TTL in every create and edit. A record created in an existing set takes
/// the set's TTL, or the TTL a `set_rrset` requests; when the listing states no TTL for the set
/// and no such request applies, the record is created with the configured `ttl`. An edit of a
/// record whose listing states no TTL, in a write that requests none, sends the configured `ttl`
/// as well, since the API requires a TTL in every edit.
///
/// Only domains delegated to Yandex name servers can be managed through the API: `list_zones`
/// leaves the others out, and `check` reports them as not found, with a detail saying why.
///
/// A listing is read in full, page by page, before anything is written. A listing whose pages
/// repeat a record, or hold another number of records than they state, is read again, three
/// times in all, and is then `Error::Protocol`: never a shorter listing.
pub struct Yandex360 {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: Yandex360Config,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record.
    pub(super) ttl: u32,
}

impl fmt::Debug for Yandex360 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Yandex360")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Yandex360 {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: Yandex360Config,
        credentials: Yandex360Credentials,
        ctx: &Context,
    ) -> Result<Yandex360, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.oauth_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("oauth_token must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::Yandex360)
            .endpoint(&settings.api)
            // Source: https://yandex.ru/dev/api360/doc/ru/access.md: the token type "OAuth"
            // precedes the token in `Authorization`; Bearer is not documented. Observed against
            // the live API of Yandex 360 on 2026-12-07 (the `tails-api` probe of plain requests):
            // the token with `Bearer` was accepted as well (`200`), and a token that is none was
            // `401`, code 16, "Не авторизован.". The client keeps the documented word.
            .auth_header("oauth_token", AUTHORIZATION, "OAuth ", token)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .message(api::error_message)
            .code(api::error_code)
            .build()?;
        Ok(Yandex360 {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api, settings.org_id),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    /// What `check` says about one zone, given the organization's domains.
    async fn check_zone(&self, zone: &DomainName, domains: &[Domain]) -> Result<ZoneCheck, Error> {
        let stated = domains
            .iter()
            .find(|domain| DomainName::parse(&domain.name).as_ref() == Ok(zone));
        Ok(match stated {
            None => ZoneCheck::new(zone.clone(), false, None),
            Some(domain) if !domain.delegated => ZoneCheck::new(
                zone.clone(),
                false,
                Some(Detail::constant(
                    "the domain is not delegated to Yandex name servers, so its DNS records \
                     cannot be managed through the API",
                )),
            ),
            // The records are read too: the scope of the domain list says nothing about the
            // scope that manages DNS.
            Some(_) => ZoneCheck::new(zone.clone(), self.api.probe(zone).await?, None),
        })
    }
}

impl crate::admission::Admitted for Yandex360 {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete and the create, each with the
        // read after an unclear answer (`records.rs`).
        crate::bounds::Timing::new(&self.admission).sections(4, 4)
    }
}

impl Provider for Yandex360 {
    fn id(&self) -> ProviderId {
        ProviderId::Yandex360
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Reads the organization's domains, which exercises the token on every call, then reads
    /// the records of every given zone that is delegated.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                let domains = self.api.domains().await?;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone, &domains).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// The domains of the organization that are delegated to Yandex, all pages.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let names: BTreeSet<DomainName> = self
                    .api
                    .domains()
                    .await?
                    .iter()
                    .filter(|domain| domain.delegated)
                    .filter_map(|domain| DomainName::parse(&domain.name).ok())
                    .collect();
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the domain, all pages, grouped into rrsets. Records of types outside the
    /// record-level type list are reported too, as skipped sets.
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
        Call::add_txt_value(zone, name)
            .observe(self, || async {
                // The apex is not written by the value operations (see `txt.rs`). A request
                // that does not fit the provider is refused before any request (design section
                // 3.1, check 4); the root and wildcard zones are left to the value layer's own
                // check 2.
                if name == zone && !zone.is_root() && !zone.is_wildcard() {
                    return Err(super::txt::apex_not_written());
                }
                values::add_per_record(self, zone, name, value, ttl).await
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
            .observe(self, || values::remove_per_record(self, zone, name, value))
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
/// [`Yandex360::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Yandex360, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Yandex360::new(settings, credentials, ctx)
}
