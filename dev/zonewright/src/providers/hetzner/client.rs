//! The Hetzner client: construction, `Debug`, zone resolution and the [`Provider`]
//! implementation. The layout of a provider module is described in the Selectel v2 client.
//!
//! Zone identifiers are cached for the life of the client; a stale one is detected and resolved
//! again (design section 3.8). Only zones in primary mode can be read or changed.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};

use crate::context::Context;
use crate::error::Error;
use crate::http::{Http, Poller, ZoneCache};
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

use super::api::{self, Api, PRIMARY};
use super::config::{self, ACTION_POLLS, HetznerConfig, HetznerCredentials};
use super::txt::Op;

/// Why a zone that exists cannot be used.
const NOT_PRIMARY: &str = "the zone is not in primary mode; only primary zones can be read or \
                           changed through the API (incorrect_zone_mode)";

/// The Hetzner DNS client (Hetzner Cloud API, zones and RRSets).
///
/// Authenticates with a project API token in `Authorization: Bearer`. The native unit is the
/// rrset, addressed by name and type. TXT value operations use its value-level actions: they ask
/// the API to add one value to an rrset or to remove the values that equal ours, spelled as the
/// API returned them. Values of other writers are never part of such a request
/// (`ValueGuarantee::PerValue`); a writer outside this process can at worst cause a duplicate of
/// our own value. The record-level operations read the rrset and then create it or replace its
/// records in one request, without a condition the API checks (`Preconditions::ReadThenWrite`);
/// record comments, rrset labels and change protection are kept, and a protected rrset is not
/// changed. Writes are actions the API completes asynchronously: the operation returns after the
/// action has finished.
///
/// Zone identifiers are cached for the life of the client; a stale one is detected and
/// resolved again.
pub struct Hetzner {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: HetznerConfig,
    /// The API.
    pub(super) api: Api,
    /// Zone name to zone identifier.
    pub(super) zones: ZoneCache,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new rrset: a number, or the zone's default.
    pub(super) ttl: RrsetTtl,
    /// How a running action is waited for.
    pub(super) poller: Poller,
}

impl fmt::Debug for Hetzner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Hetzner")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// What a lookup of a zone by name found.
enum Lookup {
    Found(String),
    Missing,
    Secondary,
}

impl Hetzner {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: HetznerConfig,
        credentials: HetznerCredentials,
        ctx: &Context,
    ) -> Result<Hetzner, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("api_token must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::Hetzner)
            .endpoint(&settings.api)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .bearer("api_token", token)
            .message(api::error_message)
            .code(api::error_code)
            .build()?;
        Ok(Hetzner {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api),
            zones: ZoneCache::new(),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            poller: Poller::new(settings.poll, ACTION_POLLS),
            config,
        })
    }

    /// Looks the zone up by name. The answer must be about the zone asked for.
    async fn lookup_zone(&self, zone: &DomainName) -> Result<Lookup, Error> {
        let Some(found) = self.api.zone(zone).await? else {
            return Ok(Lookup::Missing);
        };
        if DomainName::parse(&found.name).as_ref() != Ok(zone) {
            return Err(Error::Protocol {
                detail: Detail::constant(
                    "the provider answered with a zone other than the one asked for",
                ),
                maybe_applied: false,
            });
        }
        if found.mode != PRIMARY {
            return Ok(Lookup::Secondary);
        }
        Ok(Lookup::Found(found.id.to_string()))
    }

    /// The zone's identifier, looked up afresh. A missing zone is `Error::ZoneNotFound`, one in
    /// secondary mode `Error::Rejected` with the status the API uses for it.
    pub(super) async fn resolve_zone(&self, zone: &DomainName) -> Result<String, Error> {
        match self.lookup_zone(zone).await? {
            Lookup::Found(id) => Ok(id),
            Lookup::Missing => Err(Error::zone_not_found(zone.clone())),
            // Source: the reference, Zone RRSets, "Operation specific errors": `422`
            // `incorrect_zone_mode`.
            Lookup::Secondary => Err(Error::Rejected {
                reason: None,
                status: Some(422),
                detail: Detail::constant(NOT_PRIMARY),
                code: None,
                maybe_applied: false,
            }),
        }
    }

    async fn check_zone(&self, zone: &DomainName) -> Result<ZoneCheck, Error> {
        self.zones.forget(zone);
        Ok(match self.lookup_zone(zone).await? {
            Lookup::Found(id) => {
                self.zones.insert(zone, &id);
                ZoneCheck::new(zone.clone(), true, None)
            }
            Lookup::Missing => ZoneCheck::new(zone.clone(), false, None),
            Lookup::Secondary => {
                ZoneCheck::new(zone.clone(), false, Some(Detail::constant(NOT_PRIMARY)))
            }
        })
    }
}

impl crate::admission::Admitted for Hetzner {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // Unpaced, no token exchange, no settling section: a stop returns within the
        // attempt in flight.
        crate::bounds::Timing::new(&self.admission)
    }
}

impl Provider for Hetzner {
    fn id(&self) -> ProviderId {
        ProviderId::Hetzner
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

    /// Every zone in primary mode, all pages. The identifier of a name the listing holds under
    /// one identifier is cached, and that of a name the listing does not hold is dropped.
    ///
    /// The API addresses a zone by its name as well as by its identifier, which is taken to mean
    /// that one project holds one zone of a name; no source states it. So that nothing rests on
    /// that reading, a name the listing holds under several identifiers is listed once and its
    /// identifier is not cached (an identifier cached before is dropped): an operation on it
    /// looks the zone up by its name, and the provider decides which zone that is.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let mut ids: BTreeMap<DomainName, BTreeSet<u64>> = BTreeMap::new();
                for zone in self.api.primary_zones().await? {
                    if zone.mode != PRIMARY {
                        continue;
                    }
                    let Ok(name) = DomainName::parse(&zone.name) else {
                        continue;
                    };
                    ids.entry(name).or_default().insert(zone.id);
                }
                for (name, ids) in &ids {
                    match ids.first() {
                        Some(id) if ids.len() == 1 => self.zones.insert(name, &id.to_string()),
                        _ => self.zones.forget(name),
                    }
                }
                // A zone that left the listing (deleted, or no longer in primary mode) keeps
                // no identifier: the next operation looks it up and gets the lookup's answer.
                self.zones.retain(|name| ids.contains_key(name));
                Ok(ids.into_keys().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every rrset of the zone, all pages.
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

    /// Reads the rrset, then creates it or replaces its records, and changes its TTL when one
    /// is requested.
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
        let op = Op::new(self);
        Call::add_txt_value(zone, name)
            .observe(self, || {
                values::add_value_calls(&op, zone, name, value, ttl)
            })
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
            .observe(self, || values::remove_value_calls(&op, zone, name, value))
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

    /// The SOA rrset of the zone (`@`, type `SOA`, `soa.rs`): every field of its record, and its
    /// TTL (`RrsetTtl::ProviderDefault` where the rrset states none).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(self, zone))
            .await
    }

    /// Not offered: no source says that the API takes a change of the SOA (`soa.rs`).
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
/// [`Hetzner::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Hetzner, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Hetzner::new(settings, credentials, ctx)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use zonewright_mock::hetzner::{HetznerMock, Seed};

    use super::*;
    use crate::context::ContextOptions;
    use crate::error::ErrorKind;
    use crate::record::Txt;

    /// The number of looks at a running action is bounded: an action that never finishes ends
    /// the operation with `Transient` after the last look, and the write is not repeated. The
    /// bound of the client is [`ACTION_POLLS`], at the configured interval: the test checks
    /// that the client was built with both, then lowers them so that it does not wait minutes.
    #[tokio::test]
    async fn an_action_that_keeps_running_is_transient_after_the_last_look() {
        let mock = HetznerMock::start(Seed::standard()).await;
        mock.control().set_action_looks(u32::MAX);
        let ctx = Context::new(ContextOptions {
            loopback_only: true,
            ..ContextOptions::default()
        })
        .unwrap();
        let config = HetznerConfig {
            base_url: mock.base_url(),
            // Neither the default nor the floor, so that the interval can only come from here.
            action_poll_ms: 700,
            ..HetznerConfig::default()
        };
        let credentials = HetznerCredentials::new(SecretString::from("test-only-token".to_owned()));
        let mut client = Hetzner::new(config, credentials, &ctx).unwrap();
        assert_eq!(ACTION_POLLS, 120);
        assert_eq!(
            client.poller.bounds(),
            (Duration::from_millis(700), ACTION_POLLS)
        );
        client.poller = Poller::new(Duration::from_millis(250), 3);
        let zone = DomainName::parse("example.org").unwrap();
        let name = DomainName::parse("_acme-challenge.example.org").unwrap();
        let value = Txt::new("v1").unwrap();
        let e = client
            .add_txt_value(&zone, &name, &value, None)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient, "{e:?}");
        assert_eq!(mock.log().count(Some("GET"), "/v1/actions/*"), 3);
        assert_eq!(
            mock.log()
                .count(Some("POST"), "/v1/zones/*/rrsets/*/TXT/actions/add_records"),
            1
        );

        // A status request that is throttled or fails is not repeated by the transport: one look
        // is one request, so the number of status requests and the wait between them are the
        // poller's, as the documented bound on the wait says.
        for (value, fault) in [
            (
                "t503",
                zonewright_mock::Fault::on("GET", "/v1/actions/*")
                    .always()
                    .status(503),
            ),
            (
                "t429",
                zonewright_mock::Fault::on("GET", "/v1/actions/*")
                    .always()
                    .rate_limited("1"),
            ),
        ] {
            mock.log().clear();
            mock.faults().push(fault);
            let e = client
                .add_txt_value(&zone, &name, &Txt::new(value).unwrap(), None)
                .await
                .unwrap_err();
            mock.faults().clear();
            assert_eq!(e.kind(), ErrorKind::Transient, "{value}: {e:?}");
            assert!(e.maybe_applied(), "{value}: {e:?}");
            assert_eq!(mock.log().count(Some("GET"), "/v1/actions/*"), 3, "{value}");
        }
    }
}
