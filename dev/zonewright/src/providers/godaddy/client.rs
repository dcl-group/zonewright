//! Client construction and the public Provider operations.

use std::fmt;
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretString};

use crate::admission::{Admission, Admitted};
use crate::bounds::{TimeBound, Timing};
use crate::context::Context;
use crate::error::{Error, Operation};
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
use crate::record::{RecordType, RrSet, RrsetTtl, Soa, SoaFields, Txt, TxtBoundaries};
use crate::redact::Detail;
use crate::{rrsets, values};

use super::api::{self, Api};
use super::config::{self, GoDaddyConfig, GoDaddyCredentials};

/// The GoDaddy Domains v3 DNS client, authenticated with a personal access token.
///
/// Record and TXT operations use individual records with stable identifiers. RRset writes are
/// not atomic across records. An unclear answer to a create is reported as possibly applied;
/// the client does not replay the POST. A subsequent call reads the current state before writing.
pub struct GoDaddy {
    admission: Admission,
    config: GoDaddyConfig,
    pub(super) api: Api,
    pub(super) locks: NameLocks,
    pub(super) ttl: RrsetTtl,
}

impl fmt::Debug for GoDaddy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoDaddy")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl GoDaddy {
    /// Validates the settings and credentials and builds a client without making a request.
    pub fn new(
        config: GoDaddyConfig,
        credentials: GoDaddyCredentials,
        ctx: &Context,
    ) -> Result<Self, Error> {
        let (base, ttl) = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(config::config_error("api_token must not be empty"));
        }
        let http = Http::builder(ctx, ProviderId::GoDaddy)
            .endpoint(&base)
            .bearer("api_token", token)
            .secret(raw)
            .code(api::error_code)
            .build()?;
        Ok(Self {
            admission: Admission::new(ctx),
            config,
            api: Api { http, base },
            locks: ctx.locks().clone(),
            ttl: RrsetTtl::Explicit(ttl),
        })
    }
}

pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<GoDaddy, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    GoDaddy::new(settings, credentials, ctx)
}

impl Admitted for GoDaddy {
    fn admission(&self) -> &Admission {
        &self.admission
    }

    fn timing(&self) -> Timing {
        Timing::new(&self.admission)
    }
}

impl Provider for GoDaddy {
    fn id(&self) -> ProviderId {
        ProviderId::GoDaddy
    }

    fn time_bound(&self, operation: Operation, grace: Option<Duration>) -> TimeBound {
        crate::bounds::time_bound(self.timing(), operation, grace)
    }

    /// Probes the DNS endpoint for each supplied zone. An empty check does not exercise the PAT.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<_> = zones.into_iter().collect();
        Call::check(zones.len())
            .observe(self, || async {
                if zones
                    .iter()
                    .any(|zone| zone.is_root() || zone.is_wildcard())
                {
                    return Err(Error::InvalidInput {
                        detail: Detail::constant(
                            "the zone must not be the root or a wildcard name",
                        ),
                        code: None,
                        maybe_applied: false,
                    });
                }
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    let usable = match self.api.probe(zone).await {
                        Ok(()) => true,
                        Err(Error::ZoneNotFound { .. }) => false,
                        Err(error) => return Err(error),
                    };
                    checks.push(ZoneCheck::new(zone.clone(), usable, None));
                }
                Ok(CheckReport::new(!checks.is_empty(), checks))
            })
            .await
    }

    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones().unsupported(self).await
    }

    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone))
            .await
    }

    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .joined(self, txt, || Provider::list_rrsets(self, zone))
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

    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .joined(self, txt, || Provider::get_rrset(self, zone, name, rtype))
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
            .observe(self, || {
                values::add_per_record(self, zone, name, value, ttl)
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

    async fn get_soa(&self, zone: &DomainName) -> Result<SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || async {
                rrsets::check_list(self, zone)?;
                let records = self.records_at(zone, zone, RecordType::SOA).await?;
                let [record] = records.as_slice() else {
                    return Err(api::protocol(if records.is_empty() {
                        "the provider lists no SOA record for the zone"
                    } else {
                        "the provider lists more than one SOA record for the zone"
                    }));
                };
                // Domains v3 returned the apex SOA's TTL with an empty `data` string and
                // no separate RDATA fields (live `soa-shape` probe, 2026-12-10).
                let ttl = RrsetTtl::from_secs(record.fields.ttl).ok();
                if record.fields.data.is_empty() {
                    return Ok(SoaFields {
                        ttl,
                        ..SoaFields::default()
                    });
                }
                let soa =
                    Soa::from_data(&super::records::read_data(RecordType::SOA, &record.fields))
                        .map_err(|_| {
                            api::protocol("the provider's SOA record is not in the expected form")
                        })?;
                Ok(SoaFields::of(&soa, ttl))
            })
            .await
    }

    async fn update_soa(
        &self,
        zone: &DomainName,
        _update: &SoaFields,
    ) -> Result<SetOutcome, Error> {
        Call::update_soa(zone).unsupported(self).await
    }
}
