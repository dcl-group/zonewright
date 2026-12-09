//! The OVHcloud client: construction, `Debug`, the publication of staged changes and the
//! [`Provider`] implementation.
//!
//! The module follows the layout of every provider module: `meta.rs` (static metadata),
//! `config.rs` (settings and credentials), `api.rs` (the HTTP API, the signature and the server
//! clock), `txt.rs` (the TXT value operations over one shape of the value layer), `records.rs`
//! (the record-level operations over one shape of the record layer, and the mapping of each
//! record type), `soa.rs` (the SOA layer's backend over the `soa` endpoint) and this file.
//!
//! The zone's name is the key of every path, so there are no zone identifiers to cache and none
//! to go stale.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::future::Future;
use std::sync::{Mutex, PoisonError};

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
use crate::{rrsets, stop, values};

use super::api::{self, Api};
use super::config::{self, OvhConfig, OvhCredentials};
use super::records::Unstated;

/// The OVHcloud DNS client (the `/domain/zone` API, version 1.0).
///
/// Authenticates with an application key, an application secret and a consumer key: every
/// request carries the application key and the consumer key in headers and a signature over the
/// method, the full URL, the body and a timestamp, made with the application secret, which is
/// never sent. The timestamp follows the provider's clock: `/auth/time`, unauthenticated, is read
/// before the first signed request and again after an hour, and the time elapsed since a reading
/// is counted with a monotonic clock.
///
/// A `403` answer is [`Error::Forbidden`](crate::Error::Forbidden). At this provider it means a
/// missing permission or a consumer key that expired or was revoked (go-ovh README: "your
/// application should be prepared to receive 403 HTTP errors and prompt the user to
/// re-authenticate"); no error class documented by the sources tells the two apart. A consumer
/// key for unattended use should be created with unlimited validity.
///
/// The native unit is the individual record with an identifier: TXT value operations create one
/// record for the value being added and delete only the records that hold the value being
/// removed, under the per-name lock of the [`Context`] (`ValueGuarantee::PerValue`). Record-level
/// writes create the missing values first and delete the surplus records last; that is several
/// requests and not atomic, and a writer outside this process that changes the rrset between
/// the read and the writes is not detected (`Preconditions::ReadThenWrite`).
///
/// # Staged changes and the refresh
///
/// The API stages every record change; a change is served only after a refresh of the zone,
/// `POST /domain/zone/{zone}/refresh`, which publishes every staged change of the zone at once,
/// including changes staged by anyone else, and has no counterpart that discards them.
/// Everything below rests on two assumptions, neither documented nor observed against the live
/// API: that the record endpoints read the staged state, so that a change that is stored but
/// not published reads as present (the schema says only that a change "applies after the zone
/// is refreshed"); and that a refresh sent after the answer to a record write was received
/// publishes that write. The second is also what lego and the Terraform provider rely on: they
/// send the write, wait for its answer, then send the refresh. The rules:
///
/// - Every write operation that reaches the provider (sends at least one request about the
///   zone) ends with a refresh of the zone, whatever its outcome: also when it found nothing to
///   change (`AlreadyPresent`, `NotPresent`, `Unchanged`) and when it fails after its read
///   (`PreconditionFailed` included). What it read may be a change of an earlier operation, in
///   this or another process, whose refresh failed or never happened; the refresh publishes it,
///   so an operation that succeeds reports a published state, and a `PreconditionFailed` describes
///   one too once its refresh succeeded. A refresh is idempotent and is retried by the transport
///   like a read. It runs after the operation's name lock is released.
/// - When the refresh of an operation that succeeded fails, the operation fails with the
///   refresh's error, its text saying that the changes are stored but not published (where the
///   kind has a text: `RateLimited` has none). Nothing is undone. When the operation itself
///   failed, its own error is returned and the refresh's result is dropped.
/// - The client keeps, per zone and in this client only, the record writes it started that no
///   successful refresh has covered yet ("a refresh is owed"). While one is owed, every operation
///   in the zone refreshes: a write operation at its end on every exit, also one that fails before
///   any request; `get_rrset` and `list_rrsets` before they read, so that what they report is what
///   is served (a read that publishes is surprising; a read that reports as present a change no
///   name server serves is worse). If that refresh fails, the read fails with the refresh's error.
///   A write whose future was dropped after it was sent thus is published by the client's next
///   operation in the zone. A refresh sent while another record write of this client is in
///   flight does not cover that write: it stays owed until a refresh sent after it ended
///   succeeds. While writes of this client in the zone overlap without a gap, a refresh therefore
///   stays owed and every read in the zone refreshes first.
/// - A record write that ended without a certain outcome may still be applied by the provider
///   later, also after the refresh its own operation sends on its way out. That is a write the
///   transport judged as possibly applied (`Error::maybe_applied`: no answer, as with a timeout
///   or a connection broken after it was established; a `5xx`; a redirect; an answer that cannot
///   be read) whose last answer was not a success or a `404`, and a write whose future was
///   dropped while it was in flight. A delete the transport repeated after an attempt that may
///   have reached the provider is one when its last attempt was refused. Such a write stays owed
///   until a second refresh succeeds, sent after the first one succeeded: the client's next
///   operation in the zone refreshes once more. Its operation's error, when it fails, says
///   `maybe_applied`. A write the provider refused on its only attempt, and a write the
///   transport is certain it never sent, cost nothing extra.
/// - Under a [`Stoppable`](crate::Stoppable), the closing refresh of a write operation is a
///   settling section (design section 3.9): a stop observed by the operation does not keep it
///   from being sent, and the call then returns `Error::Stopped`. Only the grace period of the
///   stop ([`StopSignal::with_grace`](crate::StopSignal::with_grace)) ends it: no attempt of the
///   refresh starts after the grace period has passed, one in flight is not abandoned. A stopped
///   call whose stored record changes still owe a refresh, because the grace period cut the
///   refresh or the refresh failed, says `unsettled` (`Error::Stopped`); the next operation of
///   this client in the zone refreshes, and the next write operation in the zone of any client
///   publishes them. A refresh owed by an earlier operation of this client counts as well. The
///   refresh a read sends first is not a settling section: a stop before it ends the read.
///
/// What is not guaranteed: the mark lives in the client and is lost with it or with the process.
/// A change staged by a dropped future or a failed refresh and then forgotten that way is published
/// only by the next write operation in the zone that reaches the provider, in any process, or by
/// anyone else's refresh (the control panel's included); a read in another client does not
/// publish it and reports it as present. Publication of a refreshed zone by the name servers
/// takes a time the documentation does not state; the default propagation timeout is lego's. A
/// record write that ended without an answer (a timeout, a broken connection) or whose future was
/// dropped may still be applied by the provider later. If that happens after the second refresh
/// described above succeeded, no refresh of this client published it and the client owes
/// nothing: the client cannot see it. The next write operation in the zone publishes it.
///
/// # Reads
///
/// The record listing answers identifiers only, filtered by type and name with pattern matches;
/// every record is then read on its own. A read of a name with N records of the type costs
/// N + 1 requests; at the apex, and for a name with a backslash escape, the listing is filtered
/// by type only, so the read costs every record of that type in the zone plus one. A zone
/// listing costs the zone's records plus one. A read of more than 1000 records fails with
/// `Error::Protocol` instead of returning part of them; so that a name stays readable, a
/// `set_rrset` of more than 1000 records and an `add_txt_value` to a name that holds 1000 TXT
/// records are refused with `Error::InvalidInput` before anything is written. At the apex and
/// for a name with a backslash escape, where the read counts every record of the type in the
/// zone, that bound does not cover the zone's other names. The type and name of every record are
/// compared exactly on the client's side. Reads report the staged state (see above).
///
/// A record answered `404` (the provider makes a new record readable after a delay) is read
/// again, up to four times, while a new listing still holds it; that listing is one request
/// more, shared by the records of the read answered `404` at the same time.
///
/// The requests for the records of one read are made four at a time, each with its own
/// timeout and repeats, inside the operation that reads (under its name lock, and canceled
/// with it): a read of N records takes about N / 4 round trips in a row instead of N. The
/// sources this client is built from (the API's schema, the provider's guides and its own
/// clients) state no rate limit of the API, so four is the client's own choice of a small
/// number; the first record read that fails ends the read.
pub struct Ovh {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: OvhConfig,
    /// The API.
    pub(super) api: Api,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of a new record.
    pub(super) ttl: u32,
    /// For a TXT rrset whose records state no TTL: the form they have, from the read of the
    /// operation that holds the name's lock, for the create that follows it.
    txt_unstated: Mutex<HashMap<(DomainName, DomainName), Unstated>>,
}

impl fmt::Debug for Ovh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret; the application key is sent in every request.
        f.debug_struct("Ovh")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Ovh {
    /// Builds the client. Validates the settings and the credentials; makes no request.
    pub fn new(
        config: OvhConfig,
        credentials: OvhCredentials,
        ctx: &Context,
    ) -> Result<Ovh, Error> {
        let settings = config.validate(ctx)?;
        credentials.validate()?;
        let OvhCredentials {
            application_secret,
            consumer_key,
        } = credentials;
        let http = Http::builder(ctx, ProviderId::Ovh)
            .endpoint(&settings.api)
            // The consumer key goes in a header of its own with every signed request and is
            // registered with the scrubber; the application secret is never sent, and is
            // registered as well.
            .auth_header(
                "consumer_key",
                api::X_OVH_CONSUMER,
                "",
                consumer_key.expose_secret(),
            )
            .secret(application_secret.expose_secret())
            .message(api::error_message)
            .code(api::error_class)
            .build()?;
        Ok(Ovh {
            admission: crate::admission::Admission::new(ctx),
            api: Api::new(
                http,
                settings.api,
                &settings.application_key,
                application_secret,
                consumer_key,
                settings.read_pause,
            )?,
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            txt_unstated: Mutex::new(HashMap::new()),
            config,
        })
    }

    /// Remembers how the TXT rrset at `name` states no TTL (`None`: it states one, or there is
    /// none). Called by the TXT read under the name's lock.
    pub(super) fn remember_unstated(
        &self,
        zone: &DomainName,
        name: &DomainName,
        unstated: Option<Unstated>,
    ) {
        let mut map = self
            .txt_unstated
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let key = (zone.clone(), name.clone());
        match unstated {
            Some(form) => {
                map.insert(key, form);
            }
            None => {
                map.remove(&key);
            }
        }
    }

    /// The form the last TXT read at `name` found.
    pub(super) fn unstated(&self, zone: &DomainName, name: &DomainName) -> Unstated {
        self.txt_unstated
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(zone.clone(), name.clone()))
            .copied()
            .unwrap_or_default()
    }

    /// Runs the write operation `work` in `zone` and publishes what is staged (see the type's
    /// documentation, "Staged changes and the refresh"): a refresh after success, after a
    /// failure once the operation reached the provider, and on every exit while a refresh is
    /// owed.
    ///
    /// `work` builds the operation's future, which is held once, where it is awaited: a future
    /// passed in by value would stay in this future's arguments next to it. `work` only builds
    /// the future and does no work itself.
    async fn published<T, F>(&self, zone: &DomainName, work: impl FnOnce() -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        let before = self.api.contacts(zone);
        // The closing refresh is a settling section (design section 3.9): a stop does not keep
        // it from publishing what the operation stored, only the grace period of the stop does.
        let result = match work().await {
            Ok(outcome) => match stop::settling(|| self.api.refresh(zone)).await {
                Ok(()) => Ok(outcome),
                Err(e) => Err(self.api.unpublished(e)),
            },
            Err(e) => {
                if self.api.contacts(zone) != before || self.api.owed(zone) {
                    // The operation's error is the result; a failed refresh leaves the mark,
                    // and the next operation in the zone refreshes again.
                    let _ = stop::settling(|| self.api.refresh(zone)).await;
                }
                Err(e)
            }
        };
        if result.is_err() && stop::observed().is_some() {
            // `Error::Stopped::unsettled`: stored record changes still owe a refresh.
            stop::report_unsettled(self.api.owed(zone));
        }
        result
    }

    /// Runs the read `work` in `zone`, after a refresh when one is owed.
    ///
    /// The record changes that the refresh would publish were stored by an earlier call, which
    /// reported them. This call sends the refresh and nothing else that changes state, so a
    /// failed refresh says of it what its own answer says (`Error::maybe_applied`): false when
    /// the provider refused it, true when it may have been carried out.
    ///
    /// `work` builds the read's future, as for [`Ovh::published`].
    async fn settled<T, F>(&self, zone: &DomainName, work: impl FnOnce() -> F) -> Result<T, Error>
    where
        F: Future<Output = Result<T, Error>>,
    {
        if self.api.owed(zone) {
            self.api
                .refresh(zone)
                .await
                .map_err(|e| self.api.unpublished_notice(e))?;
        }
        work().await
    }
}

impl crate::admission::Admitted for Ovh {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // A single-record replacement from its delete: the delete and the create or update, each
        // with its read after an unclear answer (`records.rs`); and the closing refresh of every
        // write, a settling section of its own (`client.rs`).
        crate::bounds::Timing::new(&self.admission).sections(5, 4)
    }
}

impl Provider for Ovh {
    fn id(&self) -> ProviderId {
        ProviderId::Ovh
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// Lists the account's zones, which exercises the credentials, and reports each zone as
    /// found when the listing holds it.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let listed: BTreeSet<DomainName> = self
                    .api
                    .zones()
                    .await?
                    .iter()
                    .filter_map(|name| DomainName::parse(name).ok())
                    .collect();
                let checks = zones
                    .iter()
                    .map(|zone| ZoneCheck::new(zone.clone(), listed.contains(zone), None))
                    .collect();
                Ok(CheckReport::new(true, checks))
            })
            .await
    }

    /// Every zone of the account, in one answer.
    async fn list_zones(&self) -> Result<Vec<ZoneInfo>, Error> {
        Call::list_zones()
            .observe(self, || async {
                let names: BTreeSet<DomainName> = self
                    .api
                    .zones()
                    .await?
                    .iter()
                    .filter_map(|name| DomainName::parse(name).ok())
                    .collect();
                Ok(names.into_iter().map(ZoneInfo::new).collect())
            })
            .await
    }

    /// Every record of the zone, read one by one, grouped into rrsets. Records of types outside
    /// the record-level type list are listed too. The listing reports the staged state; a
    /// refresh this client owes the zone is sent first.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.settled(zone, || self.list_zone(zone)))
            .await
    }

    /// The rrset as the record endpoints report it (the staged state); a refresh this client
    /// owes the zone is sent first.
    async fn get_rrset(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                self.settled(zone, || rrsets::get_per_record(self, zone, name, rtype))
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
                self.published(zone, || rrsets::set_per_record(self, zone, rrset, expect))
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
                self.published(zone, || {
                    rrsets::delete_per_record(self, zone, name, rtype, expect)
                })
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
                self.published(zone, || {
                    values::add_per_record(self, zone, name, value, ttl)
                })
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
                self.published(zone, || values::remove_per_record(self, zone, name, value))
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

    /// The SOA from its own endpoint (`GET /domain/zone/{zone}/soa`, `soa.rs`): MNAME
    /// (`server`), SERIAL, REFRESH, EXPIRE and MINIMUM (`nxDomainTtl`). RETRY (no member), RNAME
    /// (`email`, whose mapping is not established) and the TTL (`ttl`, whose meaning is not
    /// established) are `None`. A refresh this client owes the zone is sent first.
    async fn get_soa(&self, zone: &DomainName) -> Result<crate::record::SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || {
                self.settled(zone, || crate::soa::get_soa(self, zone))
            })
            .await
    }

    /// Changes MNAME, SERIAL, REFRESH, EXPIRE or MINIMUM (`PUT /domain/zone/{zone}/soa` with
    /// every member as read and the named fields changed; the serial only when named), refreshes
    /// the zone before the SOA is read again, and ends with the refresh every write operation
    /// ends with. The refreshes publish everything staged in the zone, changes of other writers
    /// included (see "Staged changes and the refresh" above).
    async fn update_soa(
        &self,
        zone: &DomainName,
        update: &crate::record::SoaFields,
    ) -> Result<SetOutcome, Error> {
        Call::update_soa(zone)
            .observe(self, || {
                self.published(zone, || crate::soa::update_soa(self, zone, update))
            })
            .await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`Ovh::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Ovh, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Ovh::new(settings, credentials, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::ContextOptions;

    fn client() -> Ovh {
        let credentials = OvhCredentials::new(
            SecretString::from("test-only-as".to_owned()),
            SecretString::from("test-only-ck".to_owned()),
        );
        let ctx = Context::new(ContextOptions::default()).unwrap();
        Ovh::new(OvhConfig::new("test-only-ak".to_owned()), credentials, &ctx).unwrap()
    }

    /// The work of an operation: 4 KiB held across an await point.
    async fn work() -> Result<usize, Error> {
        let buffer = std::hint::black_box([0u8; 4096]);
        tokio::task::yield_now().await;
        Ok(buffer.len())
    }

    /// `published` and `settled` hold the operation's work once, where they await it: they build
    /// it from the closure instead of taking it by value. Measured on aarch64-apple-darwin with
    /// rustc 1.100.0 and 1.99.1, debug and release: `published` adds 48 bytes to the work and
    /// `settled` 32; taken by value, each added a copy of the work.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn the_refresh_layers_hold_the_work_once() {
        /// Most bytes either layer may add: room over what was measured, below one copy.
        const LAYER: usize = 512;
        let ovh = client();
        let zone = DomainName::parse("example.org").unwrap();
        let alone = size_of_val(&work());
        let published = size_of_val(&ovh.published(&zone, work));
        let settled = size_of_val(&ovh.settled(&zone, work));
        assert!(alone >= 4096, "{alone}");
        assert!(
            published <= alone + LAYER,
            "published: {published} bytes for a work of {alone}"
        );
        assert!(
            settled <= alone + LAYER,
            "settled: {settled} bytes for a work of {alone}"
        );
    }
}
