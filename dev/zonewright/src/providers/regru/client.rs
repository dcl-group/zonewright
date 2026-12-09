//! The reg.ru client: construction, `Debug` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API), `txt.rs` (the TXT value
//! operations over one shape of the value layer), `records.rs` (the record-level operations over
//! one shape of the record layer) and this file.
//!
//! The domain's name is the key of every call, so there are no zone identifiers to cache and
//! none to go stale.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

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
use super::config::{self, RegruConfig, RegruCredentials};

/// The reg.ru client (API 2).
///
/// Authenticates with the account's user name and API password, sent in the form body of every
/// request (never in a URL), and optionally with a TLS client certificate. The native unit is the
/// individual record, identified by owner name, type and content: TXT value operations create one
/// record for the value being added and remove only the records that hold the value being
/// removed, under the per-name lock of the [`Context`]. Values of other writers are never part of
/// a request (`ValueGuarantee::PerValue`); a writer outside this process can at worst cause a
/// duplicate of our own value.
///
/// The record-level operations cover A, AAAA, TXT, CNAME, MX, NS, SRV and CAA, and read HTTPS
/// without writing it. Replacing an
/// rrset is several requests (creates, then removals by content) and not atomic
/// (`atomic_rrset_write` is false), and a writer outside this process that changes the rrset
/// between the read and the writes is not detected (`Preconditions::ReadThenWrite`).
///
/// The API answers `success` for some adds it does not store: a TXT text the name already holds,
/// and one that differs from a held text only in the case of letters. Every add and every removal
/// is therefore followed by a read of the zone, and an operation reports a change only when that
/// read shows it. A TXT value that cannot be stored next to its case twin is `Error::Rejected`.
///
/// The API has no zone listing, so `list_zones` is unsupported. No add function has a TTL
/// parameter: the zone's settings decide, and a requested TTL is refused. Every call is a `POST`,
/// reads included; only the reads are repeated automatically, and only after a failure of the
/// transport or an HTTP status that allows it. The API states its rate limit in a `200` answer,
/// which ends the operation with `Error::RateLimited` and is never repeated by the client: a
/// request sent during a refusal appears to prolong it. The default
/// `min_request_interval_ms` of 3000 keeps one client within the documented limit.
///
/// A zone is read whole, in one answer, before anything is written; a zone whose records do not
/// fit the transport's 4 MiB limit cannot be used and fails with `Error::Protocol`.
///
/// `get_soa` reads the two SOA times the API has, the TTL of the whole zone and MINIMUM;
/// `update_soa` changes MINIMUM only (an update that names the TTL is `Error::Unsupported`).
/// `zone/update_soa` carries both times, so the TTL of the zone is sent back as read, without a
/// condition: a change of it by another writer between the read and the write (the two are at
/// least `min_request_interval_ms` apart) is set back to the value read, which changes the TTL
/// every record of the zone is served with. The API answers `success` for some values it does
/// not apply (MINIMUM `4h`, observed on 2026-12-09): the read after the write reports that as
/// `Error::Rejected` with `maybe_applied` true. The name servers serve an applied MINIMUM up to
/// a few minutes after `update_soa` returns (20 to 280 seconds were observed).
pub struct Regru {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: RegruConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// The TXT contents the TXT value operations last read at a name, for the check after a
    /// removal that nothing else went with it (`txt.rs`).
    pub(super) txt_seen: Mutex<HashMap<DomainName, Vec<String>>>,
}

impl fmt::Debug for Regru {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The user name is left out: it is sent in every request body next to the password, and
        // an API that echoes the form must not be able to put it into a printed error.
        f.debug_struct("Regru")
            .field("base_url", &self.config.base_url)
            .field(
                "min_request_interval_ms",
                &self.config.min_request_interval_ms,
            )
            .finish_non_exhaustive()
    }
}

impl Regru {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: RegruConfig,
        credentials: RegruCredentials,
        ctx: &Context,
    ) -> Result<Regru, Error> {
        let settings = config.validate(ctx)?;
        let password = credentials.password.expose_secret();
        if password.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("password must not be empty"),
                maybe_applied: false,
            });
        }
        let mut builder = Http::builder(ctx, ProviderId::Regru)
            .endpoint(&settings.api)
            // Both are form fields of every request; an API that echoes the form must not get
            // either into an error.
            .secret(&config.username)
            .secret(password)
            .pacing(settings.interval)
            .message(api::error_message);
        if let Some((cert, key)) = credentials.identity()? {
            builder = builder.client_identity(cert, key);
        }
        let http = builder.build()?;
        Ok(Regru {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(
                http,
                settings.api,
                config.username.clone(),
                SecretString::from(password.to_owned()),
            ),
            locks: ctx.locks().clone(),
            txt_seen: Mutex::new(HashMap::new()),
            config,
        })
    }

    async fn check_zone(&self, zone: &DomainName) -> Result<ZoneCheck, Error> {
        Ok(match self.api.zone_nop(zone).await {
            Ok(()) => ZoneCheck::new(zone.clone(), true, None),
            Err(Error::ZoneNotFound { .. }) => ZoneCheck::new(zone.clone(), false, None),
            // The zone exists but cannot be managed (for example, it is served by other name
            // servers): the provider's reason is the detail.
            Err(Error::Rejected { detail, .. }) => {
                ZoneCheck::new(zone.clone(), false, Some(detail))
            }
            Err(e) => return Err(e),
        })
    }
}

impl crate::admission::Admitted for Regru {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete and the create, each with the
        // read after it (`records.rs`).
        crate::bounds::Timing::new(&self.admission)
            .paced(std::time::Duration::from_millis(
                self.config.min_request_interval_ms,
            ))
            .sections(4, 4)
    }
}

impl Provider for Regru {
    fn id(&self) -> ProviderId {
        ProviderId::Regru
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Calls `nop`, which authenticates and does nothing else, so the credentials are exercised
    /// on every call whether or not a zone is given, and looks every zone up afresh with
    /// `zone/nop`.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.nop().await?;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone).await?);
                }
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every record of the zone, in one answer, grouped into rrsets.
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

    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones().unsupported(self).await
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

    /// The two SOA times the API reports, the TTL of the zone and MINIMUM; every other field is
    /// `None` (`soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(self, zone))
            .await
    }

    /// Changes MINIMUM, in whole hours or days (`soa.rs`); the TTL of the zone, the TTL every
    /// record of the zone is served with, is not changed by it and is resent as read (see
    /// [`Regru`] for what that means for a change made meanwhile by another writer).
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
/// [`Regru::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Regru, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Regru::new(settings, credentials, ctx)
}
