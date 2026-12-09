//! The Timeweb Cloud client: construction, `Debug` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API), `txt.rs` (the TXT value
//! operations over one shape of the value layer), `records.rs` (the record-level operations
//! over the per-record shape of the record layer) and this file; `names.rs` (where a listed
//! record is) and `subdomains.rs` (a create at a name that has to become a subdomain first) are
//! this provider's own.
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
/// of our own value. The client deletes no record it did not write, the TXT record the provider
/// puts at a new subdomain included (below).
///
/// Records are created and deleted with the `v2` calls, addressed to the record's owner name.
/// Every operation first reads the zone's listing, which holds the TXT records of every name
/// (and SRV records without saying whose they are), and the listing of every subdomain the provider states for the zone, which holds the other
/// records of that name, page by page and in full; a read therefore costs two requests more
/// than the zone has subdomains (the domain's answer and the zone's own listing), at one page
/// per listing, and every further page is another request. `get_rrset` and the read a
/// record-level write begins with also ask the listing of the name itself when it is not one of
/// those subdomains. A listing that ends before the total it states is `Error::Protocol`. A
/// record whose name reads two ways and whose listings do not tell which is never read, written
/// or deleted on a guess (`Error::Protocol`; `skipped` in a zone listing). The client keeps no
/// state between operations.
///
/// # What the zone listing cannot show
///
/// `list_rrsets` is complete for TXT records. A record of another type is listed only by the
/// listing of its own name, and the provider tells the names of a domain's subdomains only. A
/// name whose leftmost label begins with an underscore takes records without being a subdomain
/// (a CNAME at `_acme-challenge.www`, an A record at `_dmarc-report`), so `list_rrsets` does
/// not show such a record and reports nothing in `skipped` for it. `get_rrset`, `set_rrset` and
/// `delete_rrset` of that name do find it. An SRV record is listed when the name its service
/// belongs to is the zone or a subdomain; one whose service belongs to another name is
/// reported in `skipped`, because the provider states that it exists and not where.
///
/// # Pacing
///
/// Requests are spaced by `min_request_interval_ms`, 60 ms by default: the provider refused
/// reads after 175 within 4 s (`429` without a stated wait, `Error::RateLimited`), and a read
/// costs two requests more than the zone has subdomains. The spacing covers the requests of this
/// client, those of operations running at once included, and not those of another client of the
/// same account.
///
/// # Subdomains and the provider's SPF record
///
/// A record at a name below the zone whose leftmost label does not begin with an underscore
/// needs the name to be a subdomain of the domain. When a create is refused for that reason the
/// client adds the subdomain and creates the record; it never deletes a subdomain, so one stays
/// after its last record is gone. The provider puts a TXT record `v=spf1
/// include:_spf.timeweb.ru ~all` at every new subdomain, and the client leaves it there: a
/// create at a name that needs a new subdomain leaves that record at the name, beside the record
/// asked for, and an event at level `INFO` (target `zonewright::timeweb_cloud`) says that a
/// subdomain was added. An application that wants the TXT rrset of that name to hold only its
/// own values removes the provider's value with `remove_txt_value`. A `set_rrset` of the TXT
/// rrset at a name that holds the record replaces the whole rrset, so it removes the record as
/// part of the caller's own replacement; a `set_rrset` that itself adds the subdomain does not,
/// because the record arrives after its read, and a repeat of it then replaces the rrset. A DNS-01
/// challenge name begins with an underscore, needs no subdomain and gets no such record. A CNAME at a name that needs a new subdomain is created as asked
/// (decided by the maintainer on 2026-12-07): the create leaves the provider's TXT record next to
/// the CNAME. The API accepts that pair (observed on 2026-12-06: a CNAME created, and changed, at
/// a subdomain that held the provider's record), but the client refuses a later write of that
/// CNAME set after its read and before any write (a CNAME next to other data, RFC 1034 section
/// 3.6.2) until the TXT record is gone; the application removes it with `delete_rrset` of the
/// TXT rrset at that name, or `remove_txt_value`. A name that begins with an underscore, or that
/// already is a subdomain, gets no such record.
///
/// When the call that adds the subdomain ends without a usable answer, the operation ends with
/// that error, the record asked for is not created and `Error::maybe_applied` is true; a repeat
/// finds the subdomain in place and creates the record.
///
/// At the zone's own name the provider's name servers were seen to serve that SPF text
/// although the API listed no TXT record there; after a TXT record at the zone was created and
/// deleted, they served none. At a name below the zone whose TXT values were removed they
/// answered NXDOMAIN (live run of 2026-12-06). An application that waits for exact TXT data at
/// the zone's own name has to allow for the SPF text.
///
/// # Records
///
/// Record-level operations work on the same individual records: a replacement creates the
/// missing records, changes TTLs in place and deletes the surplus records last, in several
/// requests (`atomic_rrset_write` is false), and a writer outside this process that changes the
/// rrset between the read and the writes is not detected (`Preconditions::ReadThenWrite`).
///
/// # Records the provider accepts and does not publish
///
/// Observed on 2026-12-06, all at names whose leftmost label begins with an underscore, which
/// take records without being a subdomain:
///
/// - An SRV record whose service belongs to such a name (an owner such as
///   `_sip._tcp._p.example.org`) is accepted and listed, and while it exists the provider's
///   name servers take **no change of the whole zone**: the SOA serial stands still and nothing
///   written afterwards is served. `set_rrset` refuses such an rrset with `Error::InvalidInput`
///   before any request. One made by another writer has the same effect on everything this
///   client writes; `delete_rrset` of its name removes it, and the zone is published again.
///   `list_rrsets` reports it in `skipped` as an SRV entry under the zone's name.
/// - An A or AAAA record at such a name is accepted, listed and never served; the zone goes on
///   being published. `set_rrset` refuses such an rrset with `Error::InvalidInput` before any
///   request, since the write would report success for a record that never appears.
/// - CNAME, MX and TXT records at such names are served and are written.
///
/// A wildcard name is written like any other and gets its own subdomain.
///
/// A TXT value, at both levels, is printable ASCII without `"` and `\`, with no space at
/// either end and no two spaces in a row, of any length: what the provider was observed to
/// store as it is sent. It refuses quotes, backslashes and text outside ASCII and trims spaces
/// at the ends, so the client refuses those (`Error::InvalidInput`), by the TXT value
/// operations before any request and by `set_rrset` after its read and before any write. A
/// value of more than 255 octets is served as several strings and reads back as the one value
/// it is.
///
/// An SRV rrset is written at a name that begins with the service and the protocol
/// (`_sip._tcp.<name>`), each label beginning with an underscore, and only with the weight 0:
/// the API has no field for the weight, and the provider serves 0. Anything else is
/// `Error::InvalidInput` before any request.
///
/// Every record at the provider has a TTL of its own (`ProviderDefaultTtl::Absent`): the
/// provider gives 600 s to one written without a TTL and lists it with that number, so the
/// client always states one, the `ttl` setting (default 600) for a new rrset, and a request for
/// `RrsetTtl::ProviderDefault` is `Error::InvalidInput` before any request. A TTL change of a record sends
/// its type, its value (for MX also the priority, for SRV its fields) and the TTL, and nothing
/// else; every other update sends the record's TTL as read, because the provider resets a TTL
/// an update does not state. An A record can be bound to an App Platform application (`app_id`
/// of the create call), which the listing does not return and this client never sends; whether
/// the provider keeps that binding through an update is not documented, and is left to a mock
/// test by the maintainer's decision (2026-12-08: the account has no such application).
pub struct TimewebCloud {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: TimewebCloudConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record: always a number.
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
            .pacing(settings.interval)
            .build()?;
        Ok(TimewebCloud {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(http, settings.api),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            config,
        })
    }
}

impl crate::admission::Admitted for TimewebCloud {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete (at two paths) with its read, and
        // the create with the domain lookup, the subdomain and the create again (`records.rs`,
        // `subdomains.rs`).
        crate::bounds::Timing::new(&self.admission)
            .paced(std::time::Duration::from_millis(
                self.config.min_request_interval_ms,
            ))
            .sections(7, 7)
    }
}

impl Provider for TimewebCloud {
    fn id(&self) -> ProviderId {
        ProviderId::TimewebCloud
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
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
    /// rrsets. Records of types outside the record-level type list are listed too. Not found: a
    /// record of a type other than TXT at a name that is neither the zone nor one of those
    /// subdomains (see the type's documentation).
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
            .observe(self, || async {
                // What this API cannot hold is refused before the read (`records.rs`, "SRV").
                super::records::check_set(zone, rrset)?;
                rrsets::set_per_record(self, zone, rrset, expect).await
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
/// [`TimewebCloud::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<TimewebCloud, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    TimewebCloud::new(settings, credentials, ctx)
}
