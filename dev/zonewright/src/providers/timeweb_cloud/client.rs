//! The Timeweb Cloud client: construction, `Debug` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API), `txt.rs` (the TXT value
//! operations over one shape of the value layer), `records.rs` (the record-level operations
//! over the per-record shape of the record layer) and this file.
//!
//! The domain's name is the key of every path, so there are no zone identifiers to cache and
//! none to go stale.

use std::collections::BTreeSet;
use std::fmt;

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

use super::api::{self, Api};
use super::config::{self, TimewebCloudConfig, TimewebCloudCredentials};

/// The Timeweb Cloud client.
///
/// Authenticates with an API token sent as `Authorization: Bearer`. The native unit is the
/// individual record with an identifier: TXT value operations create one record for the value
/// being added and delete only the records that hold the value being removed, under the
/// per-name lock of the [`Context`]. Values of other writers are never part of a request
/// (`ValueGuarantee::PerValue`); a writer outside this process can at worst cause a duplicate
/// of our own value.
///
/// Records are created and deleted with the `v2` calls, addressed to the record's owner name.
/// Every operation first reads the zone's listing and the listing of every subdomain the
/// provider states for the zone, page by page and in full, the same reads `list_rrsets` makes,
/// so that a read of a name and the zone's listing always agree; a read therefore costs two
/// requests more than the zone has subdomains (the domain's answer and the zone's own listing),
/// at one page per listing, and every further page is another request. A listing that ends before the total it states is
/// `Error::Protocol`. The provider states a record's name either relative to the zone or as the
/// full name; a record whose name reads both ways and whose listings do not tell which is never
/// read, written or deleted on a guess (`Error::Protocol`; `skipped` in a zone listing). The
/// client keeps no state between operations.
///
/// Record-level operations work on the same individual records: a replacement creates the
/// missing records, changes TTLs in place and deletes the surplus records last, in several
/// requests (`atomic_rrset_write` is false), and a writer outside this process that changes the
/// rrset between the read and the writes is not detected (`Preconditions::ReadThenWrite`).
///
/// A TTL change of a record sends its type, its value (for MX also the priority) and the TTL,
/// and nothing else. An A record can be bound to an App Platform application (`app_id` of the
/// create call), which the listing does not return and this client never sends; whether the
/// provider keeps that binding through a TTL change is not documented.
pub struct TimewebCloud {
    config: TimewebCloudConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record: a number, or the provider's choice.
    pub(super) ttl: RrsetTtl,
}

impl fmt::Debug for TimewebCloud {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("TimewebCloud")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TimewebCloud {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: TimewebCloudConfig,
        credentials: TimewebCloudCredentials,
        ctx: &Context,
    ) -> Result<TimewebCloud, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("token must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::TimewebCloud)
            .endpoint(&settings.api)
            .bearer("token", token)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .message(api::error_message)
            .code(api::error_code)
            .build()?;
        Ok(TimewebCloud {
            api: Api::new(http, settings.api),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }
}

impl Provider for TimewebCloud {
    fn id(&self) -> ProviderId {
        ProviderId::TimewebCloud
    }

    /// Reads one page of the account's domains, which exercises the token on every call without
    /// naming a zone, and looks every zone up afresh.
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
                    let found = self.api.zone_exists(zone).await?;
                    checks.push(ZoneCheck::new(zone.clone(), found, None));
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every domain of the account, all pages.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let names: BTreeSet<DomainName> = self
                    .api
                    .domains()
                    .await?
                    .iter()
                    .filter_map(|domain| DomainName::parse(&domain.fqdn).ok())
                    .collect();
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// The records of the zone and of every subdomain the provider states for it, grouped into
    /// rrsets. Records of types outside the record-level type list are listed too.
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
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`TimewebCloud::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<TimewebCloud, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    TimewebCloud::new(settings, credentials, ctx)
}
