//! Record-level operations: the whole-set shape of the record layer over DNS UPDATE, with the
//! preconditions carried as RFC 2136 prerequisites (`Preconditions::Atomic`, design sections 3.4
//! and 11.3).
//!
//! The layer takes the per-name lock, reads, evaluates `Expect`, decides the outcome and calls
//! the methods below. Every message names one owner name and one type:
//!
//! - read: a signed QUERY for `name type IN` to the configured server. Only answer records owned
//!   by exactly `name`, of that type and class IN, count. The RDATA is taken as the server sent
//!   it, with compressed names expanded (RFC 3597 section 4), and converted with
//!   `RecordData::from_wire`; RDATA that does not convert is carried as non-canonical data in
//!   the generic form of RFC 3597 and written back unchanged (design section 4.9). A CNAME owned
//!   by `name` in the answer to a query for another type (RFC 1034 section 4.3.2, step 3a) is
//!   remembered for the write. An answer without the AA bit is a referral when its authority
//!   section holds the NS RRset of a zone cut at or above `name` (RFC 1034 section 4.3.2, step
//!   3b): the NS RRset of the cut itself is read from there, as the delegation it is in the
//!   parent zone; any other name at or below a cut is refused (`Error::Rejected`); a non-AA
//!   answer without a referral is `Error::ZoneNotFound`, as in the TXT value operations. A
//!   REFUSED query is `Error::Forbidden`: the record model has no outcome for a write whose
//!   prior state was not seen (`SetOutcome` has no counterpart of `AddOutcome::Accepted`), so
//!   the record-level operations need a key that may query the zone and are refused rather than
//!   reporting a guessed outcome. When the answer holds records at the name (or a CNAME there),
//!   an UPDATE of the prerequisite "name is in use" alone asks whether the name holds them or
//!   they were synthesized from a wildcard (RFC 4592; `Rfc2136::stored_at`); synthesized
//!   records are not at the name, so the read finds nothing and a write there is a creation
//!   (design section 13.4, item 23).
//! - write: one UPDATE (RFC 2136 sections 2.4 and 2.5), applied by the server as one
//!   transaction (section 3.4.2.1):
//!   - when the read found no RRset: the prerequisite "RRset does not exist" (2.4.3). For a type
//!     other than CNAME also "no CNAME RRset at the name" (a server silently ignores the add of
//!     a non-CNAME RR at a name that owns a CNAME, section 3.4.2.2); a CNAME seen by the read is
//!     refused before anything is sent (`Error::Rejected`). For a CNAME also "name is not in
//!     use" (2.4.5), since a server silently ignores a CNAME added next to other RRsets
//!     (3.4.2.2); its failure, YXDOMAIN, is `Error::Rejected`. Prerequisites are evaluated in
//!     order (section 3.2.5), so the "RRset does not exist" answer YXRRSET comes first.
//!   - when the read found the RRset: the prerequisite "RRset exists (value dependent)" (2.4.2)
//!     with every RR as read, then "delete an RRset" (2.5.2).
//!   - then "add to an RRset" (2.5.1) for every member: records that stay with their RDATA as
//!     read, new values with their wire form. All of them carry the TTL of the write, so the
//!     RRset has one TTL afterwards.
//! - delete: one UPDATE with the prerequisite "RRset exists (value dependent)" with every RR as
//!   read, then "delete an RRset". "Delete all RRsets from a name" (2.5.3) is never sent.
//!
//! The prerequisites always name the RRset as the read found it, which after the layer's
//! evaluation is the caller's expectation: `Expect::Absent` travels as "RRset does not exist"
//! and `Expect::Matches` as "RRset exists (value dependent)" with the expected RRs, exactly as
//! the server holds them. A failed prerequisite (YXRRSET, NXRRSET) therefore means the RRset
//! changed after the read: `Error::Conflict`, and the layer runs the operation once more from
//! the read, which evaluates `Expect` against the new state and ends in `PreconditionFailed`
//! when the caller's expectation no longer holds. A prerequisite cannot express a TTL; a TTL in
//! `Expect::Matches` is compared by the layer after its read.
//!
//! The updates are sent exactly once (`Transport::send_once`): a repeat of an update that was
//! applied but whose answer was lost would fail its own prerequisite and misreport the outcome.
//! Reads are repeated as every query is.
//!
//! Size: one UPDATE must fit the 65535 octets of the TCP framing (RFC 1035 section 4.2.2).
//! A requested RRset that cannot fit is refused before any request; a write that would not fit
//! once the RRs read are included in its prerequisite is refused after the read, before the
//! update is sent (`Error::InvalidInput`).
//!
//! The NS RRset at the zone apex (`ApexNs::Writable`; the layer accepts its write only under
//! `Expect::Matches`, design section 3.4): a server ignores the deletion of the apex NS RRset
//! (RFC 2136 section 3.4.2.3) and the deletion of the last NS RR there (section 3.4.2.4), so the
//! replacement is one UPDATE with the prerequisite "RRset exists (value dependent)" with every RR
//! as read, then "add to an RRset" for every member, then "delete an RR from an RRset" (section
//! 2.5.4) for each RR read that is not a member (design section 3.7). The adds come first, so the
//! apex never holds no NS RR and no deletion of the update is the last one. The SOA is written by
//! `update_soa` (`soa.rs`), never by `set_rrset`, which the layer refuses for it.
//!
//! TXT in the kept reading ([`TxtBoundaries::Kept`], design section 4.4): RDATA carries the
//! character-strings themselves (RFC 1035 section 3.3.14), so a kept read takes each RR's
//! strings as the server sent them, and a kept write encodes each member string by string
//! (`RecordData::to_wire` of kept text). Records that stay are written back with their RDATA as
//! read in both readings.
//!
//! DS (RFC 4034 section 5) is data of the parent side of a zone cut: a server answers a query for
//! DS at the name of a delegation from the parent zone, with the AA bit (RFC 4035 section
//! 3.1.4.1), so the read and the write of a DS RRset at a delegation are those of any other
//! type. Its values go through `RecordData::from_wire`, whose canonical DS text is
//! `<key tag> <algorithm> <digest type> <hex>` (design section 4.10).

use std::borrow::Cow;

use crate::error::{Error, Operation};
use crate::id::ProviderId;
use crate::locks::NameLocks;
use crate::meta::Capabilities;
use crate::name::{DomainName, TargetName};
use crate::provider::Expect;
use crate::record::{
    CharacterStrings, RecordData, RecordType, RrSet, RrsetTtl, Ttl, TxtBoundaries,
};
use crate::redact::Detail;
use crate::rrsets::{Current, Found, Member, RrsetBase, SetTtl, Stored, WholeRead, WholeSet};

use super::client::Rfc2136;
use super::transport::Answer;
use super::txt::{rcode_code, rcode_error};
use super::wire::{
    self, Builder, CLASS_IN, HEADER_LEN, MAX_MESSAGE, TYPE_CNAME, TYPE_NS, TYPE_TXT, rcode,
};

/// The most a TSIG record adds to a message (RFC 8945 section 4.2): the key name (at most 255
/// octets) and the fixed RR fields (10), the algorithm name (13 octets for each of `hmac-sha256.`,
/// `hmac-sha384.` and `hmac-sha512.`), time, fudge and MAC size (10), the MAC (at most 64, from
/// `hmac-sha512`), original ID, error and other length (6).
const TSIG_RESERVE: usize = 255 + 10 + 13 + 10 + 64 + 6;

/// Fixed fields of a resource record after its owner name: type, class, TTL, RDLENGTH.
const RR_FIXED: usize = 10;

fn invalid(text: &'static str) -> Error {
    Error::InvalidInput {
        code: None,
        detail: Detail::constant(text),
        maybe_applied: false,
    }
}

fn too_large() -> Error {
    invalid("the update would not fit one DNS message (65535 octets)")
}

fn cname_present() -> Error {
    Error::Rejected {
        reason: None,
        code: None,
        status: None,
        detail: Detail::constant(
            "the name holds a CNAME: a server ignores other records added next to it (RFC 2136 \
             section 3.4.2.2)",
        ),
        maybe_applied: false,
    }
}

/// What a read learned that the write needs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ReadContext {
    /// The answer to a query for a type other than CNAME held a CNAME owned by the name.
    cname: bool,
    /// The TTL of the RRset as read, in seconds (the smallest of its RRs); `None` when nothing
    /// was read.
    ttl: Option<u32>,
}

/// The RRset as read: the RDATA of every RR, uncompressed, as the server sent it.
#[derive(Clone, Debug)]
pub(crate) struct Prior(Vec<Vec<u8>>);

impl RrsetBase for Rfc2136 {
    fn provider(&self) -> ProviderId {
        ProviderId::Rfc2136
    }

    fn capabilities(&self) -> &Capabilities {
        &super::meta::META.capabilities
    }

    fn locks(&self) -> &NameLocks {
        &self.locks
    }

    /// Every canonical value of a type with a code has a wire form (design section 4.8).
    fn can_send(&self, rtype: RecordType, data: &RecordData) -> bool {
        data.to_wire(rtype).is_ok()
    }
}

/// The type code; the layer offers only types that have one (`TypeSet::AnyWithCode`).
fn code(rtype: RecordType) -> Result<u16, Error> {
    rtype
        .code()
        .ok_or_else(|| Error::unsupported_record_type(ProviderId::Rfc2136, rtype))
}

/// The wire length of `name`, as [`wire::put_name`] writes it.
fn name_len(name: &DomainName) -> usize {
    TargetName::from(name).wire().len()
}

impl Rfc2136 {
    /// The read of the record layer in the TXT reading `txt` (module documentation).
    async fn read_in(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> WholeRead<Self> {
        let code = code(rtype)?;
        let request = Builder::query(name, code).finish()?;
        let answer = self.transport.exchange(&request, "query").await?;
        match answer.rcode() {
            rcode::NOERROR | rcode::NXDOMAIN => {}
            rcode::REFUSED => {
                return Err(Error::Forbidden {
                    detail: Detail::constant(
                        "the server refused the query (REFUSED): the record-level operations \
                         need a key that may query the zone",
                    ),
                    maybe_applied: false,
                });
            }
            rcode::NOTAUTH => return Err(Error::zone_not_found(zone.clone())),
            other => return Err(rcode_error(other)),
        }
        let (records, cname) = if answer.response.authoritative() {
            let mut records = owned(&answer, &answer.response.answers, name, code)?;
            let mut cname = code != TYPE_CNAME
                && answer.response.answers.iter().any(|record| {
                    record.rtype == TYPE_CNAME
                        && record.class == CLASS_IN
                        && record.name == name.as_str()
                });
            // Records synthesized from a wildcard (a CNAME included) are not at the name: the
            // name holds nothing, and a write there is a creation (design section 13.4, item
            // 23).
            if (!records.is_empty() || cname) && !self.stored_at(zone, name).await? {
                records.clear();
                cname = false;
            }
            (records, cname)
        } else {
            (referral(&answer, zone, name, code)?, false)
        };
        let ttl = records.iter().map(|(_, ttl)| *ttl).min();
        let stored: Vec<Stored<Vec<u8>>> = records
            .into_iter()
            .map(|(rdata, _)| Stored {
                data: data_in(rtype, &rdata, txt),
                enabled: true,
                ttl: None,
                handle: rdata,
            })
            .collect();
        let found = (!stored.is_empty()).then(|| {
            let prior = Prior(stored.iter().map(|record| record.handle.clone()).collect());
            Found {
                records: stored,
                ttl: ttl.map(RrsetTtl::Explicit),
                snapshot: prior,
            }
        });
        Ok(Current {
            context: ReadContext {
                cname,
                ttl: ttl.map(|ttl| ttl.as_secs()),
            },
            found,
        })
    }
}

impl WholeSet for Rfc2136 {
    /// The RDATA as the server sent it, uncompressed.
    type Handle = Vec<u8>;
    type Snapshot = Prior;
    type Context = ReadContext;

    async fn read(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
    ) -> WholeRead<Self> {
        self.read_in(zone, name, rtype, TxtBoundaries::Joined).await
    }

    async fn read_with(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        txt: TxtBoundaries,
    ) -> WholeRead<Self> {
        self.read_in(zone, name, rtype, txt).await
    }

    async fn write(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        context: &ReadContext,
        prior: Option<&Prior>,
        members: &[Member<'_, Vec<u8>>],
        ttl: SetTtl,
    ) -> Result<(), Error> {
        let code = code(rtype)?;
        let ttl = match ttl {
            SetTtl::Requested(RrsetTtl::Explicit(ttl))
            | SetTtl::Existing(Some(RrsetTtl::Explicit(ttl))) => ttl.as_secs(),
            SetTtl::Existing(None | Some(RrsetTtl::ProviderDefault))
            | SetTtl::Default
            | SetTtl::Requested(RrsetTtl::ProviderDefault) => self.ttl,
        };
        let mut update = Builder::update(zone);
        if code == TYPE_NS
            && name == zone
            && let Some(Prior(rdatas)) = prior
        {
            // Knot DNS 3.4.6 answers NOERROR to the add of an NS RR the apex already holds with
            // another TTL and keeps the TTL as it was (observed on 2026-12-09,
            // `tests/rfc2136_servers.rs`, `apex_ns_replacements`; BIND 9.20.30 and PowerDNS
            // 4.9.20 take the TTL), and the RRs that stay cannot be deleted and added again
            // when they are the last ones (RFC 2136 section 3.4.2.4). A new TTL for a set that
            // keeps an RR is therefore refused before the write.
            let keeps_one = members
                .iter()
                .any(|member| matches!(member, Member::Kept(_) | Member::Enabled(_)));
            if keeps_one && context.ttl.is_some_and(|read| read != ttl) {
                return Err(invalid(
                    "the TTL of the NS rrset at the zone apex cannot be changed while one of its \
                     records stays: a server may keep the TTL of a record added again (Knot DNS \
                     does); keep the TTL, or replace every record",
                ));
            }
            return self
                .replace_apex_ns(zone, update, rdatas, members, ttl)
                .await;
        }
        // RRSIG (46) and NSEC (47) may share a name with a CNAME (RFC 4035 section 2.5).
        let beside_cname = matches!(code, 46 | 47);
        // Whether a YXRRSET answer can only mean that the name holds a CNAME.
        let mut cname_guard_only = false;
        match prior {
            None => {
                if context.cname {
                    return Err(cname_present());
                }
                update.prereq_rrset_absent(name, code)?;
                if code == TYPE_CNAME {
                    update.prereq_name_unused(name)?;
                } else {
                    update.prereq_rrset_absent(name, TYPE_CNAME)?;
                }
            }
            Some(Prior(rdatas)) => {
                if context.cname && !beside_cname {
                    return Err(cname_present());
                }
                for rdata in rdatas {
                    update.prereq_rr(name, code, rdata)?;
                }
                // A server applies the deletion and ignores the adds next to a CNAME (RFC 2136
                // section 3.4.2.2), which would leave the name without the rrset. The read does
                // not show such a CNAME reliably: a server answers a query whose type it holds
                // with that rrset alone. The prerequisite "no CNAME RRset" (section 2.4.3) makes
                // the server refuse the whole update instead; it fails with YXRRSET, and the
                // prerequisites on the rrset as read fail with NXRRSET. A CNAME replaced beside
                // other data has no prerequisite that says "no other type" (section 2.4).
                if code != TYPE_CNAME && !beside_cname {
                    update.prereq_rrset_absent(name, TYPE_CNAME)?;
                    cname_guard_only = true;
                }
                update.delete_rrset(name, code)?;
            }
        }
        for member in members {
            update.add(name, code, ttl, &member_rdata(member, rtype)?)?;
        }
        self.send_update(zone, name, update, cname_guard_only).await
    }

    async fn delete(
        &self,
        zone: &DomainName,
        name: &DomainName,
        rtype: RecordType,
        _context: &ReadContext,
        prior: &Prior,
    ) -> Result<(), Error> {
        let code = code(rtype)?;
        let mut update = Builder::update(zone);
        for rdata in &prior.0 {
            update.prereq_rr(name, code, rdata)?;
        }
        update.delete_rrset(name, code)?;
        self.send_update(zone, name, update, false).await
    }
}

/// The RDATA a member of a write is sent with: a record that stays as the server sent it, a new
/// value in its wire form (TXT of the kept reading string by string).
fn member_rdata<'m>(
    member: &'m Member<'_, Vec<u8>>,
    rtype: RecordType,
) -> Result<Cow<'m, [u8]>, Error> {
    Ok(match member {
        Member::Kept(record) | Member::Enabled(record) => Cow::Borrowed(record.handle.as_slice()),
        Member::Added(data) => Cow::Owned(
            data.to_wire(rtype)
                .map_err(|_| invalid("the record data has no wire form"))?,
        ),
    })
}

impl Rfc2136 {
    /// The replacement of the NS RRset at the zone apex (module documentation; design section
    /// 3.7): "RRset exists (value dependent)" with every RR as read (RFC 2136 section 2.4.2),
    /// "add to an RRset" for every member (2.5.1), then "delete an RR from an RRset" (2.5.4) for
    /// each RR read that is not a member. A server ignores the deletion of the apex NS RRset
    /// (section 3.4.2.3) and of the last NS RR there (3.4.2.4); with the adds first, no deletion
    /// of this update is the last, and the apex holds an NS RR throughout.
    async fn replace_apex_ns(
        &self,
        zone: &DomainName,
        mut update: Builder,
        prior: &[Vec<u8>],
        members: &[Member<'_, Vec<u8>>],
        ttl: u32,
    ) -> Result<(), Error> {
        for rdata in prior {
            update.prereq_rr(zone, TYPE_NS, rdata)?;
        }
        let mut sent: Vec<Cow<'_, [u8]>> = Vec::with_capacity(members.len());
        for member in members {
            let rdata = member_rdata(member, RecordType::NS)?;
            update.add(zone, TYPE_NS, ttl, &rdata)?;
            sent.push(rdata);
        }
        for rdata in prior {
            if !sent.iter().any(|kept| kept.as_ref() == rdata.as_slice()) {
                update.delete_rr(zone, TYPE_NS, rdata)?;
            }
        }
        self.send_update(zone, zone, update, false).await
    }

    /// Sends a record-level UPDATE once and maps its RCODE (RFC 2136 section 2.2; design
    /// sections 3.4 and 11.3). `cname_guard_only`: the only prerequisite that can fail with
    /// YXRRSET is "no CNAME RRset", so YXRRSET says that the name holds a CNAME.
    pub(super) async fn send_update(
        &self,
        zone: &DomainName,
        name: &DomainName,
        update: Builder,
        cname_guard_only: bool,
    ) -> Result<(), Error> {
        let request = update.finish().map_err(|_| too_large())?;
        if request.len() + TSIG_RESERVE > MAX_MESSAGE {
            return Err(too_large());
        }
        let answer = self.transport.send_once(&request, "update").await?;
        match answer.rcode() {
            rcode::NOERROR => Ok(()),
            rcode::YXRRSET if cname_guard_only => Err(Error::Rejected {
                reason: None,
                code: rcode_code(rcode::YXRRSET),
                status: None,
                detail: Detail::constant(
                    "the name holds a CNAME (YXRRSET): a server ignores other records added next \
                     to it (RFC 2136 section 3.4.2.2)",
                ),
                maybe_applied: false,
            }),
            // A prerequisite naming the RRset as read failed: it changed after the read.
            rcode::YXRRSET | rcode::NXRRSET => Err(Error::Conflict {
                detail: Detail::constant(
                    "the rrset changed after it was read (the server answered YXRRSET or \
                     NXRRSET to the update's prerequisite)",
                ),
                maybe_applied: false,
            }),
            // Only the "name is not in use" prerequisite of a new CNAME answers YXDOMAIN.
            rcode::YXDOMAIN => Err(Error::Rejected {
                reason: None,
                code: rcode_code(rcode::YXDOMAIN),
                status: None,
                detail: Detail::constant(
                    "the name holds other records (YXDOMAIN): a server ignores a CNAME added \
                     next to them (RFC 2136 section 3.4.2.2)",
                ),
                maybe_applied: false,
            }),
            // BIND also answers REFUSED when its checks of the zone refuse the data: an MX
            // whose target inside the zone has no address record (BIND 9.20.30, observed on
            // 2026-12-08, `tests/rfc2136_servers.rs`; the log names the reason). Nothing in the
            // answer tells the two apart.
            rcode::REFUSED => Err(Error::Forbidden {
                detail: Detail::constant(
                    "the server refused the update (REFUSED): its allow-update or update-policy \
                     does not let this key change the rrset, or the server's checks of the zone \
                     refuse the data (BIND refuses an MX whose target inside the zone has no \
                     address record)",
                ),
                maybe_applied: false,
            }),
            rcode::NOTAUTH => Err(Error::zone_not_found(zone.clone())),
            rcode::NOTZONE => Err(Error::name_outside_zone(name.clone(), zone.clone())),
            other => Err(rcode_error(other)),
        }
    }

    /// Refuses before any request a `set_rrset` whose UPDATE cannot fit one message whatever the
    /// server holds: the requested RRs, the RRs of an `Expect::Matches` set (sent back as the
    /// prerequisite), the prerequisites and the deletion of the RRset, and the TSIG record.
    /// Values without a wire form are left to the layer, which refuses them.
    pub(super) fn check_size(
        &self,
        zone: &DomainName,
        rrset: &RrSet,
        expect: Expect<'_>,
    ) -> Result<(), Error> {
        let rtype = rrset.rtype();
        let owner = name_len(rrset.name()) + RR_FIXED;
        let records = |set: &RrSet| -> usize {
            set.records()
                .iter()
                .filter_map(|data| data.to_wire(rtype).ok())
                .map(|rdata| owner + rdata.len())
                .sum()
        };
        let mut len = HEADER_LEN + name_len(zone) + 4 + 3 * owner + records(rrset) + TSIG_RESERVE;
        if let Expect::Matches(prev) = expect {
            len += records(prev);
            // The apex NS replacement also deletes each RR read that is not a member, one RR at a
            // time (`replace_apex_ns`).
            if rtype == RecordType::NS && rrset.name() == zone {
                len += records(prev);
            }
        }
        if len > MAX_MESSAGE {
            return Err(too_large());
        }
        Ok(())
    }

    /// Whether the record layer's checks before any request (design section 3.1, steps 1 to 3)
    /// pass for a `set_rrset`, so that the size check comes after them in the order of section
    /// 3.1. Step 4's other checks give the same error kind.
    pub(super) fn set_target_valid(&self, zone: &DomainName, rrset: &RrSet) -> bool {
        let caps = RrsetBase::capabilities(self);
        caps.supports(Operation::SetRrset)
            && caps.can_write(rrset.rtype())
            && rrset.rtype() != RecordType::SOA
            && !zone.is_root()
            && !zone.is_wildcard()
            && rrset.name().is_within(zone)
    }
}

/// The records of `section` owned by exactly `name`, of type `code` and class IN, with their
/// uncompressed RDATA and TTL.
pub(super) fn owned(
    answer: &Answer,
    section: &[wire::Record],
    name: &DomainName,
    code: u16,
) -> Result<Vec<(Vec<u8>, Ttl)>, Error> {
    let mut out = Vec::new();
    for record in section {
        if record.rtype != code || record.class != CLASS_IN || record.name != name.as_str() {
            continue;
        }
        let rdata = wire::rdata_uncompressed(&answer.buf, record).map_err(|_| Error::Protocol {
            detail: Detail::constant("an answer record points outside the message"),
            maybe_applied: false,
        })?;
        out.push((rdata, ttl_of(record.ttl)));
    }
    Ok(out)
}

/// A TTL as received. A value with the most significant bit set is taken as zero (RFC 2181
/// section 8).
pub(super) fn ttl_of(secs: u32) -> Ttl {
    Ttl::from_secs(secs)
        .or_else(|_| Ttl::from_secs(0))
        .unwrap_or(Ttl::MAX)
}

/// A non-authoritative answer: the NS RRset of the zone cut at `name` when the query was for NS
/// at a delegation; any other referral is refused; anything else is not an answer from an
/// authority for the zone.
fn referral(
    answer: &Answer,
    zone: &DomainName,
    name: &DomainName,
    code: u16,
) -> Result<Vec<(Vec<u8>, Ttl)>, Error> {
    let cut = answer.response.authority.iter().any(|record| {
        record.rtype == TYPE_NS
            && record.class == CLASS_IN
            && record.name != zone.as_str()
            && DomainName::parse(&record.name)
                .is_ok_and(|owner| owner.is_within(zone) && name.is_within(&owner))
    });
    if !cut {
        return Err(Error::zone_not_found(zone.clone()));
    }
    let delegation = owned(answer, &answer.response.authority, name, code)?;
    if code == TYPE_NS && !delegation.is_empty() {
        return Ok(delegation);
    }
    Err(Error::Rejected {
        reason: None,
        code: None,
        status: None,
        detail: Detail::constant(
            "the name is at or below a delegation to another zone: the server answers with a \
             referral, so its records cannot be read",
        ),
        maybe_applied: false,
    })
}

/// The value of RDATA of type `rtype` in the TXT reading `txt`: in the kept reading, a TXT
/// value is its character-strings as sent (RFC 1035 section 3.3.14), RDATA that is not a list of
/// them kept as non-canonical data in the generic form; every other value as [`data_of`].
pub(super) fn data_in(rtype: RecordType, rdata: &[u8], txt: TxtBoundaries) -> RecordData {
    if rtype.code() != Some(TYPE_TXT) || txt.for_type(rtype) == TxtBoundaries::Joined {
        return data_of(rtype, rdata);
    }
    CharacterStrings::decode(rdata)
        .and_then(|strings| strings.to_data())
        .unwrap_or_else(|_| generic(rdata))
}

/// The RFC 3597 generic form of `rdata`, as non-canonical data.
fn generic(rdata: &[u8]) -> RecordData {
    let hex: String = rdata.iter().map(|b| format!("{b:02x}")).collect();
    RecordData::non_canonical(&format!("\\# {} {hex}", rdata.len()))
}

/// The value of RDATA of type `rtype`: canonical through `RecordData::from_wire`, or the RFC 3597
/// generic form kept as non-canonical data when the RDATA is not valid for its type (design
/// section 4.9).
pub(super) fn data_of(rtype: RecordType, rdata: &[u8]) -> RecordData {
    RecordData::from_wire(rtype, rdata).unwrap_or_else(|_| generic(rdata))
}
