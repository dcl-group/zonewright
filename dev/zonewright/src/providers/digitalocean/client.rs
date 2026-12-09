//! The DigitalOcean client: construction, `Debug` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API), `txt.rs` (the TXT value
//! operations over one shape of the value layer), `records.rs` (the record-level operations over
//! one shape of the record layer, and the mapping of each record type) and this file.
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
use crate::record::{RecordType, RrSet, RrsetTtl, Ttl, Txt};
use crate::redact::Detail;
use crate::{rrsets, values};

use super::api::{self, Api};
use super::config::{self, DigitalOceanConfig, DigitalOceanCredentials};

/// The DigitalOcean DNS client (API v2).
///
/// Authenticates with a personal access token sent as `Authorization: Bearer`. The native unit
/// is the individual record with an identifier: TXT value operations create one record for
/// the value being added and delete only the records that hold the value being removed, under
/// the per-name lock of the [`Context`]. Values of other writers are never part of a request
/// (`ValueGuarantee::PerValue`); a writer outside this process can at worst cause a duplicate
/// of our own value.
///
/// Record-level writes work on the same records: a replacement creates the missing values first
/// and deletes the surplus records last, so the name never loses all its values; it is several
/// requests and not atomic (`atomic_rrset_write` is false), and a writer outside this process
/// that changes the rrset between the read and the writes is not detected
/// (`Preconditions::ReadThenWrite`).
///
/// A listing of records is read in full, page by page, before anything is written; the answer
/// of a listing that ends before the total it states is `Error::Protocol`.
///
/// `check` reads the account (`GET /v2/account`), for which a custom-scoped token needs the
/// `account:read` scope. No other operation reads the account. A token the API does not accept
/// is answered `401` (observed on 2026-12-08 for a well-formed token that is not the account's:
/// `{"id":"Unauthorized","message":"Unable to authenticate you"}`), which the client reports as
/// `Error::Auth`.
///
/// # When a change is served
///
/// Observed against the live API on 2026-12-06: the provider's name servers served an rrset at
/// a name that held none of that type within a fraction of a second, and went on answering an
/// rrset that was then changed or deleted from a cache, for up to the TTL that rrset had (a set
/// with a TTL of 300 was still served unchanged 120 seconds after its replacement). The API's
/// own reads show every change at once. A value added to a new name is therefore visible at
/// once, and a value added to an rrset that exists, or removed from one, only once the TTL the
/// rrset had before has passed: an application that waits for a DNS-01 value at a name that
/// already holds TXT values waits at least that TTL, which can be longer than the provider's
/// default propagation timeout. Records this client creates get the `ttl` setting, 30 seconds
/// by default, unless the caller asks for another TTL or the rrset already has one.
///
/// A negative answer is kept as well. Observed the same day: a name the three servers had
/// answered NXDOMAIN for, then created with a TTL of 30, was not served by all of them at the
/// same moment within 300 seconds; each first served it after 68 to 98 seconds, and two of them
/// answered NXDOMAIN again at the end, which fits several nodes behind one address, each with a
/// cache of its own. A wildcard created next to it, which nobody had asked for, was served by
/// all three within 0.06 seconds. The zone's SOA states a negative TTL of 1800 seconds. So an
/// application never asks the provider's name servers for a name before writing it: a wait
/// that starts after the write meets none of this at a new name. If something did ask while
/// the name did not exist (an ACME client's own check, a monitor), allow for the negative TTL
/// of the zone's SOA, 1800 seconds in the zone observed, and not for the propagation timeout.
///
/// # TXT
///
/// The API takes the `data` of a TXT record as the value itself, with no quoting of its own,
/// and serves its octets (observed against the live API on 2026-12-06). The client writes a
/// value as its text and reads `data` as the value, double quotes included, at record level and
/// in the TXT value operations, a space at either end included (observed on 2026-12-07).
/// Refused with [`Error::InvalidInput`], by the TXT value operations before any request and by
/// `set_rrset` after its read and before any write: a value with a backslash and an empty
/// value, which the API refuses; a value that is not UTF-8; and a value with a control
/// character, which the API does not serve as stored (a tab, observed on 2026-12-07).
///
/// # CAA
///
/// For the tags `issue` and `issuewild` the API takes the CA's domain name with a final dot;
/// the client adds it on a write and removes it on a read, so the value in an rrset is the one
/// RFC 8659 defines (`letsencrypt.org`); `;` alone ("no CA may issue") is sent as it is, as the
/// API was observed to store and serve it. Refused with [`Error::InvalidInput`] after the read of
/// `set_rrset` and before any write, because the API refuses them or no source shows their form:
/// an empty value, a value with parameters (`ca.example.net; account=1`), and an `issue` or
/// `issuewild` value that is not a domain name or ends with a dot.
///
/// # The zone apex
///
/// The NS rrset at the apex is a set of ordinary records: `set_rrset` replaces it under
/// `Expect::Matches` only, creates before deletes, so that the set is never empty; the provider
/// takes a set without its own name servers too (observed on 2026-12-09), and the crate does not
/// compare it with the parent's delegation: a wrong set can make the zone unreachable. The SOA:
/// [`Provider::get_soa`] and [`Provider::update_soa`] say what is read and written.
pub struct DigitalOcean {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: DigitalOceanConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record.
    pub(super) ttl: u32,
}

/// The TTL a create is sent with: the number chosen for the record, else `setting`, the client's
/// `ttl`.
///
/// A create always carries a number. In the model this provider has no "no explicit TTL"
/// (`provider_default_ttl` is `Absent`), so a record that joins a set whose TTL the read did not
/// state takes the setting, as a record of a new set does (design section 3.6). The record
/// path and the TXT path both send what this returns.
pub(super) fn create_ttl(chosen: Option<Ttl>, setting: u32) -> u32 {
    chosen.map_or(setting, Ttl::as_secs)
}

impl fmt::Debug for DigitalOcean {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("DigitalOcean")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl DigitalOcean {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: DigitalOceanConfig,
        credentials: DigitalOceanCredentials,
        ctx: &Context,
    ) -> Result<DigitalOcean, Error> {
        let settings = config.validate(ctx)?;
        let raw = credentials.api_token.expose_secret();
        let token = raw.trim();
        if token.is_empty() {
            return Err(Error::Config {
                detail: Detail::constant("api_token must not be empty"),
                maybe_applied: false,
            });
        }
        let http = Http::builder(ctx, ProviderId::DigitalOcean)
            .endpoint(&settings.api)
            .bearer("api_token", token)
            // The token as given is registered too, whether or not it was trimmed.
            .secret(raw)
            .message(api::error_message)
            .code(api::error_code)
            .build()?;
        Ok(DigitalOcean {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }

    async fn check_zone(&self, zone: &DomainName) -> Result<ZoneCheck, Error> {
        Ok(match self.api.domain(zone).await? {
            None => ZoneCheck::new(zone.clone(), false, None),
            Some(stated) => {
                // The answer must be about the domain asked for.
                if DomainName::parse(&stated).as_ref() != Ok(zone) {
                    return Err(Error::Protocol {
                        detail: Detail::constant(
                            "the provider answered with a domain other than the one asked for",
                        ),
                        maybe_applied: false,
                    });
                }
                ZoneCheck::new(zone.clone(), true, None)
            }
        })
    }
}

impl crate::admission::Admitted for DigitalOcean {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete with its read after a `404`, and
        // the create or update (`records.rs`).
        crate::bounds::Timing::new(&self.admission).sections(3, 3)
    }
}

impl Provider for DigitalOcean {
    fn id(&self) -> ProviderId {
        ProviderId::DigitalOcean
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Reads the account, which exercises the token on every call, and looks every zone up
    /// afresh.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                self.api.account().await?;
                let mut checks = Vec::with_capacity(zones.len());
                for zone in zones {
                    checks.push(self.check_zone(zone).await?);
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
                    .filter_map(|domain| DomainName::parse(&domain.name).ok())
                    .collect();
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the domain, all pages, grouped into rrsets. Records of types outside the
    /// record-level type list are listed too.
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

    /// The SOA: the TTL from the SOA record, MNAME, RNAME and the four times from the domain's
    /// zone file; no serial, since the name servers serve 0 whatever the zone file says
    /// (observed against the live API on 2026-12-09; `soa.rs`).
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || crate::soa::get_soa(self, zone))
            .await
    }

    /// Changes MINIMUM and the TTL of the SOA rrset, together: the provider sets both (and the
    /// zone file's `$TTL`) from the SOA record's one writable member, its `ttl`. An update names
    /// both with one value of at least 300, or it is `Error::InvalidInput` before any request
    /// (observed against the live API on 2026-12-09; `soa.rs`).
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
/// [`DigitalOcean::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<DigitalOcean, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    DigitalOcean::new(settings, credentials, ctx)
}
