//! The RFC 2136 client: construction, `Debug`, `check` and the [`Provider`] implementation.
//!
//! The module follows the layout of every provider module (see the Selectel v2 client), with the
//! HTTP-specific `api.rs` replaced by the protocol: `wire.rs` (the DNS message format),
//! `tsig.rs` (RFC 8945 signatures) and `transport.rs` (DNS over TCP with timeouts and bounded
//! repeats). Design section 9, choice 9: a hand-written wire format and TSIG, not a DNS library.
//!
//! Sources: RFC 2136 (DNS UPDATE), RFC 8945 (TSIG), RFC 5936 (AXFR), RFC 7766 and RFC 1035
//! section 4.2.2 (DNS over TCP), RFC 1035 section 4 (the message format), and lego
//! `providers/dns/rfc2136/rfc2136.go`.

use std::fmt;

use secrecy::SecretString;

use crate::context::Context;
use crate::error::Error;
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::name::DomainName;
use crate::operation::Call;
use crate::provider::{
    AddOutcome, CheckReport, DeleteOutcome, Expect, Provider, RemoveOutcome, SetOutcome, ZoneCheck,
    ZoneInfo, ZoneListing,
};
use crate::providers::stored;
use crate::record::{RecordType, RrSet, RrsetTtl, SoaFields, Txt, TxtBoundaries};
use crate::redact::Detail;
use crate::rrsets;
use crate::soa;
use crate::values;

use super::axfr::Limits;
use super::config::{self, Rfc2136Config, Rfc2136Credentials};
use super::transport::{Transport, UNSIGNED_NOTAUTH, UNSIGNED_REFUSED};
use super::txt::{rcode_error, rcode_text};
use super::wire::{Builder, TYPE_SOA, rcode};

/// The client for a name server that accepts DNS UPDATE (RFC 2136) authenticated with TSIG
/// (RFC 8945): BIND, Knot, PowerDNS and others run by the application's operator.
///
/// Talks DNS over TCP to the configured `server`; every request is signed and every answer
/// verified. TXT values are added and removed one RR at a time, so a foreign value is never
/// part of a write (`ValueGuarantee::PerValue`). The protocol has no listing of zones.
///
/// `list_rrsets` transfers the zone (AXFR, RFC 5936) with the same key, so the key needs the
/// server's permission to transfer the zone. The listing holds every rrset in the form
/// `get_rrset` reads it. Sets at or below a delegation other than its NS and DS sets (glue,
/// occluded records) are listed too, but the record-level operations cannot address them
/// (`Error::Rejected`); the SOA is listed and written by `update_soa` only. The records a DNSSEC signer keeps
/// (DNSKEY, RRSIG, NSEC, NSEC3, NSEC3PARAM) are reported in `ZoneListing::skipped`; CDS,
/// CDNSKEY, ZONEMD and private types are listed as plain sets, even where a signer maintains
/// them. One attempt of a transfer is bounded at the setting
/// [`max_transfer_mib`](Rfc2136Config::max_transfer_mib) on the wire (64 MiB by default),
/// 100 000 messages, four times that setting of records held once decoded (256 MiB by
/// default), `request_timeout` per message and 20 times `request_timeout` as a whole; up to 3 attempts are made for a transient failure, and an
/// attempt that runs out of time is such a failure. One `list_rrsets` can therefore take up to
/// 3 × (`connect_timeout` + 20 × `request_timeout`) plus less than 2 seconds of back-off
/// between the attempts: 30 minutes 30 seconds, plus that back-off, with the default timeouts
/// of [`ContextOptions`](crate::ContextOptions) (10 s and 30 s).
///
/// When the server lets the key update but refuses its queries, the TXT value operations send
/// their change without reading first and report `AddOutcome::Accepted` or
/// `RemoveOutcome::Accepted`. Such a removal sends the value in 255-octet character-strings, so
/// it cannot match a record that holds the same value cut elsewhere, and still reports
/// `Accepted`.
///
/// The record-level operations `get_rrset`, `set_rrset` and `delete_rrset` accept every type
/// with a type code (SOA through `get_soa` and `update_soa` only). They read by query and
/// write one UPDATE whose prerequisites name the RRset as read, so the server refuses a write
/// to an RRset that changed in between (`Preconditions::Atomic`). They need a key that may
/// query the zone: a refused query is `Error::Forbidden`, since the record model has no outcome
/// for a write whose prior state was not seen.
///
/// The NS RRset at the zone apex is written by `set_rrset` under `Expect::Matches` only, as one
/// UPDATE that adds the new RRs before it deletes the old ones one by one, since a server
/// ignores the deletion of the whole apex NS RRset and of its last RR (RFC 2136 sections 3.4.2.3
/// and 3.4.2.4). The crate does not compare the set with the parent zone's delegation: a wrong
/// set can make the zone unreachable. A DS RRset is read and written at the name of a
/// delegation, where a server answers for it from the parent side (RFC 4035 section 3.1.4.1).
///
/// `update_soa` sends one UPDATE whose prerequisite names the SOA as read, and never sends it
/// without that prerequisite. A server that fails the prerequisite although its SOA is unchanged
/// gets nothing written, and the call is `Error::Conflict` with a hint. Observed with PowerDNS
/// 4.9.20 (2026-12-09): with its default settings an `update_soa` right after another one fails
/// so until a change of another record of the zone advances the serial; with the zone metadata
/// `SOA-EDIT` it can serve another SOA than it stores, and `update_soa` then fails so until the
/// two agree. BIND with inline signing is expected to fail it as well (not run).
///
/// TXT records can be read and written in the kept reading (`TxtBoundaries::Kept`): RDATA carries
/// the character-strings themselves (RFC 1035 section 3.3.14), and the client sends and reads
/// them as they are.
///
/// A query for a name that does not exist is answered from a wildcard that covers it (RFC
/// 4592), with nothing in the answer to tell. When a read finds records, the client therefore
/// sends one more request, an UPDATE that holds only the prerequisite "name is in use" and
/// changes nothing; the server evaluates it against the names it stores, so records answered
/// from a wildcard are not taken for records at the name. A read that finds nothing costs one
/// request, one that finds records two. A server that refuses that UPDATE (a key that may query
/// but not update) leaves the read as it was, and with such a key a wildcard's answer cannot be
/// told from records at the name.
///
/// Servers answer some refusals without a TSIG record: Knot DNS an unknown key name, a key of
/// another algorithm, a key its ACL does not list for the zone and a zone it does not serve;
/// PowerDNS every TSIG failure, a clock difference included. Such an answer cannot be verified.
/// An unsigned NOTAUTH or REFUSED is reported as `Error::Auth` naming every cause, and a write
/// answered so says that it may have been applied.
pub struct Rfc2136 {
    /// The client's place under the context's cap on calls at a time (`crate::admission`).
    admission: crate::admission::Admission,
    config: Rfc2136Config,
    pub(super) transport: Transport,
    /// The per-name locks of the context.
    pub(super) locks: NameLocks,
    /// TTL of new records.
    pub(super) ttl: u32,
    /// The limits of a zone transfer, from the setting `max_transfer_mib`.
    pub(super) transfer_limits: Limits,
}

impl fmt::Debug for Rfc2136 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The settings hold no secret.
        f.debug_struct("Rfc2136")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Rfc2136 {
    /// Builds the client. Validates the settings and the credentials, including the loopback
    /// policy of the context; makes no request and no name lookup.
    pub fn new(
        config: Rfc2136Config,
        credentials: Rfc2136Credentials,
        ctx: &Context,
    ) -> Result<Rfc2136, Error> {
        let settings = config.validate(&credentials, ctx)?;
        Ok(Rfc2136 {
            admission: crate::admission::Admission::new(ctx),
            transport: Transport::new(settings.server, settings.key, ctx),
            locks: ctx.locks().clone(),
            ttl: settings.ttl,
            transfer_limits: Limits::new(settings.max_transfer_octets),
            config,
        })
    }

    /// One zone of `check`: an UPDATE of the zone whose only content is the prerequisite "the
    /// apex name is in use" (RFC 2136 section 2.4.4). It changes nothing and tells whether the
    /// key is accepted, the server is authoritative for the zone and the zone accepts updates
    /// from this key.
    ///
    /// An unsigned NOTAUTH or REFUSED answer (Knot DNS sends NOTAUTH for a zone it does not
    /// serve and for a key it does not accept, PowerDNS REFUSED for an update whose TSIG fails;
    /// observed on 2026-12-08) is `Unverified`: the zone is reported not found with
    /// the error's text, and the answer proves nothing about the key.
    async fn check_zone(&self, zone: &DomainName) -> Result<Checked, Error> {
        let mut update = Builder::update(zone);
        update.prereq_name_in_use(zone)?;
        let answer = match self.transport.exchange(&update.finish()?, "check").await {
            Ok(answer) => answer,
            Err(Error::Auth { detail, .. }) if unsigned_refusal(&detail) => {
                return Ok(Checked::Unverified(ZoneCheck::new(
                    zone.clone(),
                    false,
                    Some(detail),
                )));
            }
            Err(e) => return Err(e),
        };
        let not_found = |text: &'static str| {
            Ok(Checked::Verified(ZoneCheck::new(
                zone.clone(),
                false,
                Some(Detail::constant(text)),
            )))
        };
        match answer.rcode() {
            rcode::NOERROR => Ok(Checked::Verified(ZoneCheck::new(zone.clone(), true, None))),
            rcode::SERVFAIL => Err(rcode_error(rcode::SERVFAIL)),
            rcode::REFUSED => not_found(
                "the server refused an update of the zone (REFUSED): its allow-update or \
                 update-policy does not let this key change it",
            ),
            other => not_found(rcode_text(other)),
        }
    }

    /// Whether records a query found owned by `name` are stored there, or were synthesized from
    /// a wildcard (RFC 4592): an UPDATE of `zone` whose only content is the prerequisite "name
    /// is in use" (RFC 2136 section 2.4.4) for `name`. It changes nothing.
    ///
    /// A query for a name that does not exist is answered from the wildcard of its closest
    /// encloser with the owner rewritten to the name, and without DNSSEC nothing in the answer
    /// tells the two apart. A prerequisite is evaluated against the names the zone holds, never
    /// expanded: BIND 9.20.30, Knot DNS 3.4.6 and PowerDNS 4.9.20 answer NXDOMAIN for a name
    /// below a wildcard and NOERROR for a stored one (observed on 2026-12-08,
    /// `tests/rfc2136_servers.rs`). An answered name cannot be an empty non-terminal, so "in
    /// use" is exactly "not synthesized".
    ///
    /// `true`: the records are stored at the name. `false` (NXDOMAIN): they were synthesized,
    /// and the name holds nothing. A server that does not answer the question leaves the answer
    /// as it was read, `true`: a signed REFUSED (BIND and PowerDNS, for a key that may query but
    /// not update), an unsigned NOTAUTH or REFUSED (Knot DNS 3.4.6 answers NOTAUTH without a
    /// TSIG record for a key its ACL lets query and transfer but not update; observed on
    /// 2026-12-08), and NOTIMP (a server without UPDATE). With such a key a wildcard's answer
    /// cannot be told from records at the name. Any other RCODE is an error.
    pub(super) async fn stored_at(
        &self,
        zone: &DomainName,
        name: &DomainName,
    ) -> Result<bool, Error> {
        let mut update = Builder::update(zone);
        update.prereq_name_in_use(name)?;
        let answer = match self.transport.exchange(&update.finish()?, "probe").await {
            Ok(answer) => answer,
            Err(Error::Auth { detail, .. }) if unsigned_refusal(&detail) => return Ok(true),
            Err(e) => return Err(e),
        };
        match answer.rcode() {
            rcode::NOERROR | rcode::REFUSED | rcode::NOTIMP => Ok(true),
            rcode::NXDOMAIN => Ok(false),
            rcode::NOTAUTH => Err(Error::zone_not_found(zone.clone())),
            rcode::NOTZONE => Err(Error::name_outside_zone(name.clone(), zone.clone())),
            other => Err(rcode_error(other)),
        }
    }
}

/// True when `detail` is the text of an unsigned NOTAUTH or REFUSED (`transport::verdict_error`).
fn unsigned_refusal(detail: &Detail) -> bool {
    detail.as_str() == UNSIGNED_NOTAUTH || detail.as_str() == UNSIGNED_REFUSED
}

/// The result of `check_zone`: whether the answer was verified.
enum Checked {
    /// A signed answer, which proves the key.
    Verified(ZoneCheck),
    /// An unsigned NOTAUTH or REFUSED answer: the zone is not usable, and the key is not
    /// proven.
    Unverified(ZoneCheck),
}

impl crate::admission::Admitted for Rfc2136 {
    fn admission(&self) -> &crate::admission::Admission {
        &self.admission
    }

    fn timing(&self) -> crate::bounds::Timing {
        // No settling section: an UPDATE is one request (design section 3.9).
        crate::bounds::Timing::new(&self.admission).connecting(&self.admission)
    }
}

impl Provider for Rfc2136 {
    fn id(&self) -> ProviderId {
        ProviderId::Rfc2136
    }

    fn time_bound(
        &self,
        operation: crate::Operation,
        grace: Option<std::time::Duration>,
    ) -> crate::TimeBound {
        crate::bounds::time_bound(crate::admission::Admitted::timing(self), operation, grace)
    }

    /// For each zone, sends a signed UPDATE that changes nothing (see `check_zone`); a verified
    /// answer proves the key. Without zones, sends a signed QUERY for the SOA of the root: the
    /// server signs its answer, whatever it is, only when it accepted the request's signature
    /// (RFC 8945 section 5.3), so that tests the key without naming a zone. A server that
    /// answers it without a TSIG record (Knot DNS does, whatever the key) proves nothing, and
    /// the report says `credentials_verified` false. A TSIG error is
    /// `Error::Auth`. A zone answered with an unsigned NOTAUTH or REFUSED is reported not found;
    /// when no zone got a signed answer, the result is `Error::Auth`, since nothing proved the
    /// key.
    ///
    /// The update changes nothing, and a server that checks its update policy per record of
    /// the update section has nothing to check: BIND 9.20.30 answers NOERROR to a key that may
    /// change nothing in the zone (observed on 2026-12-08). `found` therefore says that the
    /// server serves the zone and accepts the key for it, not which names the key may change.
    async fn check<'a>(
        &self,
        zones: impl IntoIterator<Item = &'a DomainName> + Send,
    ) -> Result<CheckReport, Error> {
        let zones: Vec<DomainName> = zones.into_iter().cloned().collect();
        Call::check(zones.len())
            .observe(self, || async {
                let zones = zones.as_slice();
                if zones.is_empty() {
                    let query = Builder::query(&DomainName::root(), TYPE_SOA).finish()?;
                    let answer = match self.transport.exchange(&query, "check").await {
                        Ok(answer) => answer,
                        // Knot DNS 3.4.6 answers a query for a zone it does not serve REFUSED
                        // without a TSIG record, also with a key it accepts (observed on
                        // 2026-12-08): the answer proves nothing about the key either way.
                        Err(Error::Auth { detail, .. }) if unsigned_refusal(&detail) => {
                            return Ok(CheckReport::new(false, Vec::new()));
                        }
                        Err(e) => return Err(e),
                    };
                    if answer.rcode() == rcode::SERVFAIL {
                        return Err(rcode_error(rcode::SERVFAIL));
                    }
                    return Ok(CheckReport::new(true, Vec::new()));
                }
                let mut checks = Vec::with_capacity(zones.len());
                let mut verified = false;
                for zone in zones {
                    match self.check_zone(zone).await? {
                        Checked::Verified(check) => {
                            verified = true;
                            checks.push(check);
                        }
                        Checked::Unverified(check) => checks.push(check),
                    }
                }
                // No signed answer: nothing shows that the server accepted the key, and an
                // unsigned refusal is what servers send for a key they do not accept.
                if !verified && let Some(first) = checks.first() {
                    return Err(Error::Auth {
                        detail: first
                            .detail
                            .clone()
                            .unwrap_or_else(|| Detail::constant(UNSIGNED_NOTAUTH)),
                        maybe_applied: false,
                    });
                }
                Ok(CheckReport::new(true, checks))
            })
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

    async fn set_rrset(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<SetOutcome, Error> {
        Call::set_rrset(zone, rrset)
            .observe(self, || async {
                if self.set_target_valid(zone, rrset) {
                    self.check_size(zone, rrset, expect)?;
                }
                rrsets::set_whole_set(self, zone, rrset, expect).await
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

    /// One zone transfer (AXFR, RFC 5936) of `zone`, signed with the client's key; every
    /// message of the answer is verified (RFC 8945 section 5.3.1) before any record counts.
    /// A server that refuses the transfer with a signed REFUSED (BIND does) gives
    /// `Error::Forbidden`; a server that answers a denied transfer without a signature (Knot
    /// DNS and PowerDNS answer NOTAUTH without TSIG, observed on 2026-12-08) gives
    /// `Error::Auth`, unverified, with a text that names every cause.
    async fn list_rrsets(&self, zone: &DomainName) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone, TxtBoundaries::Joined))
            .await
    }

    /// `list_rrsets` in the TXT reading `txt`: in the kept reading each TXT value is the
    /// character-strings of its RDATA as the transfer delivered them.
    async fn list_rrsets_with(
        &self,
        zone: &DomainName,
        txt: TxtBoundaries,
    ) -> Result<ZoneListing, Error> {
        Call::list_rrsets(zone)
            .observe(self, || self.list_zone(zone, txt))
            .await
    }

    /// `get_rrset` in the TXT reading `txt`: in the kept reading each TXT value is the
    /// character-strings of its RDATA as the server sent them.
    async fn get_rrset_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> Result<Option<RrSet>, Error> {
        Call::get_rrset(zone, name, rtype)
            .observe(self, || {
                rrsets::get_whole_set_with(self, zone, name, rtype, txt)
            })
            .await
    }

    /// The SOA of `zone` by a signed query (`soa.rs`): every field, and the TTL of the SOA RR.
    async fn get_soa(&self, zone: &DomainName) -> Result<SoaFields, Error> {
        Call::get_soa(zone)
            .observe(self, || soa::get_soa(self, zone))
            .await
    }

    /// One UPDATE that adds the new SOA RR under the prerequisite of the SOA RR as read (RFC 2136
    /// sections 2.4.2 and 3.4.2.2; `soa.rs`). Every field of the RR can be named; the TTL of the
    /// SOA rrset cannot, since PowerDNS 4.9.20 keeps it (`meta.rs`). Where the update names no
    /// serial, the new RR carries the serial as read plus one, since a server ignores an SOA
    /// whose serial is not greater; what the server does with the serial afterwards is its own
    /// (`SoaSerial::Unknown`). The update is never sent without the prerequisite: a server that
    /// fails it although its SOA is unchanged (PowerDNS 4.9.20 after an SOA replacement, or with
    /// `SOA-EDIT`) gets nothing written, and the call is `Error::Conflict` (`soa.rs`).
    async fn update_soa(&self, zone: &DomainName, update: &SoaFields) -> Result<SetOutcome, Error> {
        Call::update_soa(zone)
            .observe(self, || soa::update_soa(self, zone, update))
            .await
    }
}

/// Builds the client from stored configuration: deserializes both objects and calls
/// [`Rfc2136::new`].
pub(crate) fn from_json(
    settings: &str,
    credentials: &SecretString,
    ctx: &Context,
) -> Result<Rfc2136, Error> {
    let (settings, credentials) = stored::parse(settings, credentials, &config::STORED_FORM)?;
    Rfc2136::new(settings, credentials, ctx)
}
