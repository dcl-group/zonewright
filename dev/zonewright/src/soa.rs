//! The SOA layer (design section 3.10): `get_soa` and `update_soa`, implemented once over a
//! private trait a client implements.
//!
//! A client supplies the read and the write of its API ([`SoaBackend`]). The checks before any
//! request, the lock of the zone's name, the "nothing to do" outcome, the serial rule, the read
//! after the write and the safe points of a stop are this module's.
//!
//! # What `update_soa` does
//!
//! 1. The checks before any request: the operation is offered, every named field is in
//!    `Capabilities::soa_fields`, the zone is neither the root nor a wildcard, the update names a
//!    field, its TTL is one the provider accepts, and [`SoaBackend::check_soa`] (bounds the
//!    provider documents, an RNAME its API cannot carry).
//! 2. The lock of the zone's name (`NameLocks`), which every write at the apex takes: an SOA
//!    update and a `set_rrset` at the zone's name are serialized.
//! 3. [`SoaBackend::read_soa`]. When every named field already has its value: `Unchanged`. A named
//!    serial is checked against the serial read (RFC 1982): an equal one is no change, a smaller
//!    one `Error::InvalidInput`.
//! 4. A safe point of a stop, then [`SoaBackend::write_soa`] with the fields as read, the target
//!    (the fields as read with the named ones changed) and the update itself.
//! 5. `read_soa` again: a named field that does not have its value is `Error::Rejected` with
//!    `maybe_applied` true. The read may be ended by a stop like any read; the error then says
//!    `maybe_applied` true as well.
//!
//! At a provider with atomic preconditions (`Preconditions::Atomic`) a write the provider refused
//! because the SOA changed since the read (`Error::Conflict`) runs once more from the read, after
//! a safe point, as in the record layer.
//!
//! # Plugging a provider in
//!
//! ```text
//! impl SoaBackend for MyClient {
//!     type SoaContext = ZoneId;                                  // what the read hands the write
//!     async fn read_soa(&self, zone) -> Result<(SoaFields, ZoneId), Error> // GET the SOA
//!     async fn write_soa(&self, zone, ctx, current, target, update)        // PUT / PATCH / change
//!     fn check_soa(&self, zone, update) -> Result<(), Error>    // optional: documented bounds
//! }
//! impl Provider for MyClient {
//!     async fn get_soa(..) {
//!         Call::get_soa(zone).observe(self, || soa::get_soa(self, zone)).await
//!     }
//!     async fn update_soa(..) {
//!         Call::update_soa(zone).observe(self, || soa::update_soa(self, zone, update)).await
//!     }
//! }
//! ```

// Not every client implements the SOA layer: in a build without `all-providers` parts of it can
// be unused; with all providers nothing here may be dead (design section 9.2).
#![cfg_attr(not(feature = "all-providers"), allow(dead_code))]

use std::future::Future;

use crate::error::{Error, Operation, OperationPart};
use crate::meta::Preconditions;
use crate::name::DomainName;
use crate::provider::SetOutcome;
use crate::record::{RrsetTtl, SoaField, SoaFields};
use crate::redact::Detail;
use crate::rrsets::RrsetBase;
use crate::stop;
use crate::values::ttl_refusal;

/// How many times `update_soa` runs at a provider with atomic preconditions: once, and once more
/// after the provider refused the write because the SOA changed.
const ATOMIC_ATTEMPTS: usize = 2;

/// The SOA of a zone as a client's API reads and writes it.
///
/// `update_soa` holds the lock of the zone's name while it calls `read_soa` and `write_soa`, and
/// the lock is not reentrant: both call the client's own requests (its API calls, its own rrset
/// write of the SOA record), never a `Provider` method nor a function of the record layer
/// (`rrsets::set_*`, `rrsets::delete_*`), which would wait for that lock, or for a second permit
/// of the client's cap on calls, for ever.
pub(crate) trait SoaBackend: RrsetBase {
    /// What the read hands to the write: the zone identifier, an etag, the SOA record or the
    /// zone settings object as read.
    type SoaContext: Send + Sync;

    /// The fields of the zone's SOA, every field the provider reports, and what a write needs.
    /// A zone without an SOA is `Error::Protocol`. The TTL is reported as a record's TTL is
    /// (`rrsets::Stored::ttl`): `Some(RrsetTtl::Explicit(n))` for a number,
    /// `Some(RrsetTtl::ProviderDefault)` where the SOA rrset has no TTL of its own, `None` where
    /// the read does not tell.
    fn read_soa(
        &self,
        zone: &DomainName,
    ) -> impl Future<Output = Result<(SoaFields, Self::SoaContext), Error>> + Send;

    /// Writes `target`: the fields as read (`current`) with the fields `update` names changed,
    /// except the serial, which `target` holds only when `update` names it. `update` never
    /// names a serial equal to the one read: the layer takes such a serial out, since it is no
    /// change. A provider whose request carries every field sends `target` whole, and sends a
    /// serial only when `target` has one, so that a serial the provider advanced since the read
    /// is never sent back; a provider whose request requires a serial says so, with its source,
    /// where it implements this. One that takes the named fields alone sends those of `update`.
    /// A conditional write is conditional on `context` or `current` and answers a change since
    /// the read with `Error::Conflict`. Where the provider moves the serial itself or needs it
    /// moved (RFC 2136: the serial as read plus one when `update` names none, under the
    /// prerequisite of the SOA as read), the client does that here. A write the provider
    /// completes asynchronously is waited for here.
    fn write_soa(
        &self,
        zone: &DomainName,
        context: &Self::SoaContext,
        current: &SoaFields,
        target: &SoaFields,
        update: &SoaFields,
    ) -> impl Future<Output = Result<(), Error>> + Send;

    /// The client's checks of an update before any request, after the layer's own: a value
    /// outside a bound the provider documents, an RNAME the API cannot carry. The default
    /// accepts every update.
    fn check_soa(&self, zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
        let _ = (zone, update);
        Ok(())
    }
}

fn invalid(text: &'static str) -> Error {
    Error::InvalidInput {
        detail: Detail::constant(text),
        code: None,
        maybe_applied: false,
    }
}

/// The zone is neither the root nor a wildcard name.
fn check_zone(zone: &DomainName) -> Result<(), Error> {
    if zone.is_root() || zone.is_wildcard() {
        return Err(invalid("the zone must not be the root or a wildcard name"));
    }
    Ok(())
}

/// `get_soa`: the checks, then the read. Takes no lock.
pub(crate) async fn get_soa<B: SoaBackend>(
    backend: &B,
    zone: &DomainName,
) -> Result<SoaFields, Error> {
    if !backend.capabilities().supports(Operation::GetSoa) {
        return Err(Error::unsupported(backend.provider(), Operation::GetSoa));
    }
    check_zone(zone)?;
    Ok(backend.read_soa(zone).await?.0)
}

/// The checks of `update_soa` before any request (module documentation, step 1).
fn check_update<B: SoaBackend>(
    backend: &B,
    zone: &DomainName,
    update: &SoaFields,
) -> Result<(), Error> {
    let caps = backend.capabilities();
    if !caps.supports(Operation::UpdateSoa) {
        return Err(Error::unsupported(backend.provider(), Operation::UpdateSoa));
    }
    if let Some(field) = update.named().find(|field| !caps.can_update_soa(*field)) {
        return Err(Error::unsupported_for(
            backend.provider(),
            Operation::UpdateSoa,
            Some(OperationPart::SoaField(field)),
        ));
    }
    check_zone(zone)?;
    if update.is_empty() {
        return Err(invalid("the SOA update names no field"));
    }
    match update.ttl {
        // The TTL of the SOA rrset is set as a number. No source establishes how a provider
        // turns it into its default, and a read could not tell the two apart everywhere.
        Some(RrsetTtl::ProviderDefault) => {
            return Err(invalid(
                "the TTL of the SOA rrset is set as a number; the provider's default cannot be \
                 requested for it",
            ));
        }
        Some(ttl) if !caps.accepts_ttl(ttl) => {
            return Err(invalid(ttl_refusal(caps, ttl)));
        }
        _ => {}
    }
    backend.check_soa(zone, update)
}

/// `serial` follows `current` in serial-number arithmetic (RFC 1982 section 3.2): it is greater,
/// and not the one value exactly 2^31 away, whose order RFC 1982 leaves undefined.
pub(crate) fn serial_follows(serial: u32, current: u32) -> bool {
    let distance = serial.wrapping_sub(current);
    distance != 0 && distance < 1 << 31
}

/// `update_soa`: the checks, the lock of the zone's name, and the update, run once more after a
/// conflict at an atomic provider.
pub(crate) async fn update_soa<B: SoaBackend>(
    backend: &B,
    zone: &DomainName,
    update: &SoaFields,
) -> Result<SetOutcome, Error> {
    check_update(backend, zone, update)?;
    let _guard = backend.locks().lock(zone).await?;
    let mut attempt = 1;
    loop {
        match update_soa_once(backend, zone, update).await {
            Err(Error::Conflict { .. })
                if backend.capabilities().preconditions == Preconditions::Atomic
                    && attempt < ATOMIC_ATTEMPTS =>
            {
                stop::point(stop::at::RERUN)?;
                attempt += 1;
            }
            result => return result,
        }
    }
}

async fn update_soa_once<B: SoaBackend>(
    backend: &B,
    zone: &DomainName,
    update: &SoaFields,
) -> Result<SetOutcome, Error> {
    let (current, context) = backend.read_soa(zone).await?;
    if let Some(serial) = update.serial {
        let Some(read) = current.serial else {
            return Err(Error::Protocol {
                detail: Detail::constant("the provider did not report the serial of the SOA"),
                maybe_applied: false,
            });
        };
        if serial != read && !serial_follows(serial, read) {
            return Err(invalid(
                "the requested serial does not follow the serial of the SOA in serial-number \
                 arithmetic (RFC 1982)",
            ));
        }
    }
    // A named serial equal to the one read is no change of that field: it is not named at the
    // write, where it would be sent as the serial (which an RFC 2136 server ignores the SOA
    // for, RFC 2136 section 3.4.2.2) or checked after a provider advanced it.
    let trimmed;
    let update = if update.serial.is_some() && update.serial == current.serial {
        trimmed = SoaFields {
            serial: None,
            ..update.clone()
        };
        &trimmed
    } else {
        update
    };
    if update.named().all(|field| current.same(update, field)) {
        return Ok(SetOutcome::Unchanged);
    }
    // The serial is sent only when named (decision of the review of 2026-12-09): the serial as
    // read, sent back, would undo an advance the provider made since the read.
    let target = SoaFields {
        serial: update.serial,
        ..current.updated_by(update)
    };
    stop::point(stop::at::WRITE)?;
    backend
        .write_soa(zone, &context, &current, &target, update)
        .await?;
    // The read after the write: whatever ends it, the write may have been applied.
    let (after, _) = backend
        .read_soa(zone)
        .await
        .map_err(|error| error.with_maybe_applied(true))?;
    if let Some(field) = update.named().find(|field| !after.same(update, *field)) {
        return Err(if after.has(field) {
            Error::Rejected {
                status: None,
                detail: Detail::constant(not_taken(field)),
                code: None,
                maybe_applied: true,
                reason: None,
            }
        } else {
            Error::Protocol {
                detail: Detail::constant(
                    "the provider did not report a field of the SOA it was asked to change",
                ),
                maybe_applied: true,
            }
        });
    }
    Ok(SetOutcome::Replaced)
}

/// The detail of a field the provider did not take: the read after the write found another value.
fn not_taken(field: SoaField) -> &'static str {
    match field {
        SoaField::Mname => {
            "the provider answered the write and kept another value of the SOA mname"
        }
        SoaField::Rname => {
            "the provider answered the write and kept another value of the SOA rname"
        }
        SoaField::Serial => {
            "the provider answered the write and kept another value of the SOA serial"
        }
        SoaField::Refresh => {
            "the provider answered the write and kept another value of the SOA refresh"
        }
        SoaField::Retry => {
            "the provider answered the write and kept another value of the SOA retry"
        }
        SoaField::Expire => {
            "the provider answered the write and kept another value of the SOA expire"
        }
        SoaField::Minimum => {
            "the provider answered the write and kept another value of the SOA minimum"
        }
        SoaField::Ttl => "the provider answered the write and kept another TTL of the SOA rrset",
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::{SoaBackend, serial_follows};
    use crate::error::{Error, ErrorKind, Operation, OperationPart};
    use crate::id::ProviderId;
    use crate::locks::NameLocks;
    use crate::meta::{
        ApexNs, Capabilities, Preconditions, ProviderDefaultTtl, SoaSerial, TtlSupport,
        TxtBoundarySupport, TypeSet, ValueGuarantee,
    };
    use crate::name::{DomainName, TargetName};
    use crate::provider::SetOutcome;
    use crate::record::{RecordType, RrsetTtl, SoaField, SoaFields};
    use crate::rrsets::RrsetBase;

    fn caps(preconditions: Preconditions, fields: &'static [SoaField]) -> Capabilities {
        Capabilities {
            list_zones: false,
            list_rrsets: false,
            get_rrset: false,
            set_rrset: true,
            delete_rrset: false,
            add_txt_value: false,
            remove_txt_value: false,
            record_types: TypeSet::Listed(&[RecordType::NS]),
            read_only_types: &[],
            txt_plain_only: true,
            txt_values: ValueGuarantee::NotOffered,
            preconditions,
            atomic_rrset_write: true,
            ttl: TtlSupport::PerRrset {
                min: 60,
                max: 86_400,
            },
            provider_default_ttl: ProviderDefaultTtl::Absent,
            asynchronous: false,
            list_is_transfer: false,
            cancel_safe: true,
            check_and_list_zones_cancel_safe: true,
            staged_changes: false,
            provider_added_records: &[],
            txt_boundaries: TxtBoundarySupport::NotKept,
            get_soa: true,
            update_soa: !fields.is_empty(),
            soa_fields: fields,
            soa_fields_by_plan: &[],
            soa_serial: SoaSerial::Application,
            apex_ns: ApexNs::Writable,
        }
    }

    const ALL: &[SoaField] = &SoaField::ALL;
    const SOME: &[SoaField] = &[SoaField::Refresh, SoaField::Minimum, SoaField::Ttl];

    #[derive(Default)]
    struct State {
        fields: SoaFields,
        /// Requests that reached the fake, in order.
        log: Vec<&'static str>,
        /// The write answers success and leaves this field as it was.
        ignores: Option<SoaField>,
        /// The write answers success and does not report this field afterwards.
        forgets: Option<SoaField>,
        /// The next write is refused with `Error::Conflict`.
        conflict_next_write: bool,
        /// The read after the write fails.
        fail_read_back: bool,
        /// The write fails with a transient error after it was sent.
        fail_write: bool,
        /// The last update the write was given.
        sent: Option<SoaFields>,
        /// A server that follows RFC 2136 section 3.4.2.2 (an SOA whose serial is not greater
        /// is ignored), behind a client that follows the `write_soa` contract (the serial as read
        /// plus one where `update` names none, else the named one).
        rfc2136: bool,
        /// Another write at another name of the zone, which the provider counts as a change of
        /// the zone, lands between the read and the write (the serial advances).
        bump_before_write: bool,
    }

    struct Fake {
        state: Arc<Mutex<State>>,
        locks: NameLocks,
        caps: Capabilities,
    }

    impl RrsetBase for Fake {
        fn provider(&self) -> ProviderId {
            ProviderId::Rfc2136
        }
        fn capabilities(&self) -> &Capabilities {
            &self.caps
        }
        fn locks(&self) -> &NameLocks {
            &self.locks
        }
    }

    impl SoaBackend for Fake {
        type SoaContext = SoaFields;

        async fn read_soa(&self, _zone: &DomainName) -> Result<(SoaFields, SoaFields), Error> {
            crate::stop::before_request()?;
            let mut state = self.state.lock().unwrap();
            let after_write = state.log.last() == Some(&"write");
            state.log.push("read");
            if after_write && std::mem::take(&mut state.fail_read_back) {
                return Err(Error::transient("no answer"));
            }
            Ok((state.fields.clone(), state.fields.clone()))
        }

        async fn write_soa(
            &self,
            _zone: &DomainName,
            context: &SoaFields,
            current: &SoaFields,
            target: &SoaFields,
            update: &SoaFields,
        ) -> Result<(), Error> {
            crate::stop::before_request()?;
            let mut state = self.state.lock().unwrap();
            state.log.push("write");
            assert_eq!(context, current);
            assert_eq!(
                *target,
                SoaFields {
                    serial: update.serial,
                    ..current.updated_by(update)
                }
            );
            assert!(update.serial.is_none() || update.serial != current.serial);
            if std::mem::take(&mut state.bump_before_write) {
                state.fields.serial = state.fields.serial.map(|s| s.wrapping_add(1));
            }
            state.sent = Some(update.clone());
            if std::mem::take(&mut state.conflict_next_write) {
                return Err(Error::conflict("the SOA changed"));
            }
            if self.caps.preconditions == Preconditions::Atomic && state.fields != *context {
                return Err(Error::conflict("the SOA changed"));
            }
            // The provider keeps every field the request does not carry.
            let mut written = state.fields.updated_by(target);
            if state.rfc2136 {
                let sent = match update.serial {
                    Some(_) => target.serial,
                    None => current.serial.map(|s| s.wrapping_add(1)),
                };
                let (Some(sent), Some(stored)) = (sent, state.fields.serial) else {
                    return Err(Error::protocol("no serial"));
                };
                if !super::serial_follows(sent, stored) {
                    // Ignored by the server, answered with success (RFC 2136 3.4.2.2).
                    return Ok(());
                }
                written.serial = Some(sent);
            }
            if let Some(field) = state.ignores {
                written = written.updated_by(&only(&state.fields, field));
            }
            if let Some(field) = state.forgets {
                clear(&mut written, field);
            }
            state.fields = written;
            if state.fail_write {
                return Err(Error::Transient {
                    detail: crate::redact::Detail::constant("no answer"),
                    maybe_applied: true,
                });
            }
            Ok(())
        }

        fn check_soa(&self, _zone: &DomainName, update: &SoaFields) -> Result<(), Error> {
            match update.refresh {
                Some(refresh) if refresh < 600 => Err(Error::invalid_input("refresh below 600")),
                _ => Ok(()),
            }
        }
    }

    /// The fields of `fields` with only `field` named.
    fn only(fields: &SoaFields, field: SoaField) -> SoaFields {
        let mut one = SoaFields::default();
        match field {
            SoaField::Mname => one.mname = fields.mname.clone(),
            SoaField::Rname => one.rname = fields.rname.clone(),
            SoaField::Serial => one.serial = fields.serial,
            SoaField::Refresh => one.refresh = fields.refresh,
            SoaField::Retry => one.retry = fields.retry,
            SoaField::Expire => one.expire = fields.expire,
            SoaField::Minimum => one.minimum = fields.minimum,
            SoaField::Ttl => one.ttl = fields.ttl,
        }
        one
    }

    fn clear(fields: &mut SoaFields, field: SoaField) {
        match field {
            SoaField::Mname => fields.mname = None,
            SoaField::Rname => fields.rname = None,
            SoaField::Serial => fields.serial = None,
            SoaField::Refresh => fields.refresh = None,
            SoaField::Retry => fields.retry = None,
            SoaField::Expire => fields.expire = None,
            SoaField::Minimum => fields.minimum = None,
            SoaField::Ttl => fields.ttl = None,
        }
    }

    fn name(text: &str) -> TargetName {
        TargetName::parse(text).unwrap()
    }

    fn zone() -> DomainName {
        DomainName::parse("example.org").unwrap()
    }

    fn ttl(secs: u32) -> RrsetTtl {
        RrsetTtl::from_secs(secs).unwrap()
    }

    fn initial() -> SoaFields {
        SoaFields {
            mname: Some(name("ns1.example.net.")),
            rname: Some(name("hostmaster.example.org.")),
            serial: Some(2_026_120_801),
            refresh: Some(7200),
            retry: Some(900),
            expire: Some(1_209_600),
            minimum: Some(300),
            ttl: Some(ttl(3600)),
        }
    }

    fn soa_fake(preconditions: Preconditions, fields: &'static [SoaField]) -> Fake {
        Fake {
            state: Arc::new(Mutex::new(State {
                fields: initial(),
                ..State::default()
            })),
            locks: NameLocks::new(),
            caps: caps(preconditions, fields),
        }
    }

    impl Fake {
        fn log(&self) -> Vec<&'static str> {
            self.state.lock().unwrap().log.clone()
        }
        fn fields(&self) -> SoaFields {
            self.state.lock().unwrap().fields.clone()
        }
        fn with(&self, edit: impl FnOnce(&mut State)) {
            edit(&mut self.state.lock().unwrap());
        }
    }

    fn update(edit: impl FnOnce(&mut SoaFields)) -> SoaFields {
        let mut fields = SoaFields::default();
        edit(&mut fields);
        fields
    }

    #[tokio::test]
    async fn get_soa_reads_the_fields() {
        let fake = soa_fake(Preconditions::ReadThenWrite, SOME);
        assert_eq!(super::get_soa(&fake, &zone()).await.unwrap(), initial());
        assert_eq!(fake.log(), ["read"]);
        let off = Fake {
            caps: Capabilities {
                get_soa: false,
                ..fake.caps
            },
            ..fake
        };
        let e = super::get_soa(&off, &zone()).await.unwrap_err();
        assert!(matches!(
            e,
            Error::Unsupported {
                operation: Operation::GetSoa,
                part: None,
                ..
            }
        ));
        let root = super::get_soa(&off, &DomainName::root()).await.unwrap_err();
        assert_eq!(root.kind(), ErrorKind::Unsupported);
        assert_eq!(off.log(), ["read"]);
    }

    #[tokio::test]
    async fn every_refusal_comes_before_any_request() {
        let fake = soa_fake(Preconditions::ReadThenWrite, SOME);
        let none = SoaFields::default();
        let cases: Vec<(SoaFields, DomainName, ErrorKind, Option<OperationPart>)> = vec![
            // A field outside `soa_fields`.
            (
                update(|u| u.serial = Some(1)),
                zone(),
                ErrorKind::Unsupported,
                Some(OperationPart::SoaField(SoaField::Serial)),
            ),
            (
                update(|u| {
                    u.minimum = Some(60);
                    u.mname = Some(name("ns2.example.net."));
                }),
                zone(),
                ErrorKind::Unsupported,
                Some(OperationPart::SoaField(SoaField::Mname)),
            ),
            // An empty update, a root or wildcard zone.
            (none.clone(), zone(), ErrorKind::InvalidInput, None),
            (
                update(|u| u.minimum = Some(60)),
                DomainName::root(),
                ErrorKind::InvalidInput,
                None,
            ),
            (
                update(|u| u.minimum = Some(60)),
                DomainName::parse("*.example.org").unwrap(),
                ErrorKind::InvalidInput,
                None,
            ),
            // A TTL the provider does not accept, and the provider's default it has none of.
            (
                update(|u| u.ttl = Some(ttl(30))),
                zone(),
                ErrorKind::InvalidInput,
                None,
            ),
            (
                update(|u| u.ttl = Some(RrsetTtl::ProviderDefault)),
                zone(),
                ErrorKind::InvalidInput,
                None,
            ),
            // A bound of the client.
            (
                update(|u| u.refresh = Some(599)),
                zone(),
                ErrorKind::InvalidInput,
                None,
            ),
        ];
        for (update, zone, kind, part) in cases {
            let e = super::update_soa(&fake, &zone, &update).await.unwrap_err();
            assert_eq!(e.kind(), kind, "{update:?}");
            assert_eq!(e.unsupported_part(), part, "{update:?}");
            assert!(!e.maybe_applied());
        }
        // Not offered at all.
        let off = Fake {
            caps: caps(Preconditions::ReadThenWrite, &[]),
            ..fake
        };
        let e = super::update_soa(&off, &zone(), &update(|u| u.minimum = Some(60)))
            .await
            .unwrap_err();
        assert!(matches!(
            e,
            Error::Unsupported {
                operation: Operation::UpdateSoa,
                part: None,
                ..
            }
        ));
        assert!(off.log().is_empty());
    }

    #[tokio::test]
    async fn an_update_changes_the_named_fields_only() {
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        let wanted = update(|u| {
            u.minimum = Some(60);
            u.refresh = Some(3600);
            u.ttl = Some(ttl(600));
        });
        let outcome = super::update_soa(&fake, &zone(), &wanted).await.unwrap();
        assert_eq!(outcome, SetOutcome::Replaced);
        assert_eq!(fake.log(), ["read", "write", "read"]);
        let after = fake.fields();
        assert_eq!(after, initial().updated_by(&wanted));
        assert_eq!(after.serial, initial().serial);
        assert_eq!(fake.state.lock().unwrap().sent, Some(wanted.clone()));
        // A repeat finds every named field as named and writes nothing.
        let again = super::update_soa(&fake, &zone(), &wanted).await.unwrap();
        assert_eq!(again, SetOutcome::Unchanged);
        assert_eq!(fake.log(), ["read", "write", "read", "read"]);
        // So does an update of fields that already have their values.
        let same = update(|u| u.mname = initial().mname);
        assert_eq!(
            super::update_soa(&fake, &zone(), &same).await.unwrap(),
            SetOutcome::Unchanged
        );
    }

    #[tokio::test]
    async fn the_read_after_the_write_finds_a_field_not_taken() {
        for field in [SoaField::Minimum, SoaField::Ttl, SoaField::Mname] {
            let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
            fake.with(|s| s.ignores = Some(field));
            let wanted = update(|u| {
                u.minimum = Some(60);
                u.ttl = Some(ttl(600));
                u.mname = Some(name("ns9.example.net."));
            });
            let e = super::update_soa(&fake, &zone(), &wanted)
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::Rejected, "{field}");
            assert!(e.maybe_applied(), "{field}");
            assert!(
                e.detail().unwrap().as_str().contains(match field {
                    SoaField::Ttl => "TTL",
                    other => other.as_str(),
                }),
                "{e}"
            );
            assert_eq!(fake.log(), ["read", "write", "read"]);
        }
        // A field the provider no longer reports after the write.
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.forgets = Some(SoaField::Retry));
        let e = super::update_soa(&fake, &zone(), &update(|u| u.retry = Some(1800)))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(e.maybe_applied());
        // The read after the write fails: the write may have been applied.
        let fake = fake_with_read_back_failure();
        let e = super::update_soa(&fake, &zone(), &update(|u| u.retry = Some(1800)))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.maybe_applied());
    }

    fn fake_with_read_back_failure() -> Fake {
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.fail_read_back = true);
        fake
    }

    #[test]
    fn serial_number_arithmetic() {
        assert!(serial_follows(2, 1));
        assert!(!serial_follows(1, 1));
        assert!(!serial_follows(1, 2));
        // Wrap-around: 0 follows the largest serial, and 2^31 - 1 steps ahead is the furthest.
        assert!(serial_follows(0, u32::MAX));
        assert!(serial_follows(5, u32::MAX - 5));
        assert!(serial_follows((1 << 31) - 1, 0));
        // Exactly 2^31 away: undefined, refused either way.
        assert!(!serial_follows(1 << 31, 0));
        assert!(!serial_follows(0, 1 << 31));
        assert!(!serial_follows(u32::MAX, 0));
    }

    #[tokio::test]
    async fn the_serial_rule() {
        let current = initial().serial.unwrap();
        // Greater: written.
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        let greater = update(|u| u.serial = Some(current + 1));
        assert_eq!(
            super::update_soa(&fake, &zone(), &greater).await.unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.fields().serial, Some(current + 1));
        // Equal: no change of that field.
        let equal = update(|u| u.serial = Some(current + 1));
        assert_eq!(
            super::update_soa(&fake, &zone(), &equal).await.unwrap(),
            SetOutcome::Unchanged
        );
        // Equal beside another field that changes: the other field is written.
        let both = update(|u| {
            u.serial = Some(current + 1);
            u.minimum = Some(60);
        });
        assert_eq!(
            super::update_soa(&fake, &zone(), &both).await.unwrap(),
            SetOutcome::Replaced
        );
        // Smaller, or exactly 2^31 away: refused after the read, nothing written.
        for serial in [current - 1, current.wrapping_add(1 << 31)] {
            let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
            let e = super::update_soa(&fake, &zone(), &update(|u| u.serial = Some(serial)))
                .await
                .unwrap_err();
            assert_eq!(e.kind(), ErrorKind::InvalidInput, "{serial}");
            assert!(!e.maybe_applied());
            assert_eq!(fake.log(), ["read"]);
        }
        // Wrap-around: from the largest serial to a small one.
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.fields.serial = Some(u32::MAX - 1));
        assert_eq!(
            super::update_soa(&fake, &zone(), &update(|u| u.serial = Some(3)))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.fields().serial, Some(3));
        // A provider that does not report the serial cannot check it.
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.fields.serial = None);
        let e = super::update_soa(&fake, &zone(), &update(|u| u.serial = Some(3)))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Protocol);
        assert!(!e.maybe_applied());
    }

    #[tokio::test]
    async fn a_conflict_at_an_atomic_provider_runs_again_from_the_read() {
        let fake = soa_fake(Preconditions::Atomic, ALL);
        fake.with(|s| s.conflict_next_write = true);
        let wanted = update(|u| u.minimum = Some(60));
        assert_eq!(
            super::update_soa(&fake, &zone(), &wanted).await.unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.log(), ["read", "write", "read", "write", "read"]);
        // A read-then-write provider does not repeat it.
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.conflict_next_write = true);
        let e = super::update_soa(&fake, &zone(), &wanted)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Conflict);
        assert_eq!(fake.log(), ["read", "write"]);
    }

    /// The update takes the lock of the zone's name, the key a write of the record layer at the
    /// apex takes too (`rrsets::set_*` lock the owner name, the zone's name at the apex): a guard
    /// of that key held elsewhere holds the update back.
    #[tokio::test(start_paused = true)]
    async fn the_lock_of_the_zone_name_serializes_it_with_writes_at_the_apex() {
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        let wanted = update(|u| u.minimum = Some(60));
        let apex = zone();
        let guard = fake.locks.lock(&apex).await.unwrap();
        let waiting = super::update_soa(&fake, &apex, &wanted);
        tokio::pin!(waiting);
        let timed_out = tokio::time::timeout(Duration::from_secs(5), waiting.as_mut()).await;
        assert!(
            timed_out.is_err(),
            "the update ran beside a write at the apex"
        );
        assert!(fake.log().is_empty());
        drop(guard);
        assert_eq!(waiting.await.unwrap(), SetOutcome::Replaced);
        // A lock of another name does not hold it up.
        let other = DomainName::parse("www.example.org").unwrap();
        let _guard = fake.locks.lock(&other).await.unwrap();
        let again = update(|u| u.minimum = Some(120));
        assert_eq!(
            super::update_soa(&fake, &zone(), &again).await.unwrap(),
            SetOutcome::Replaced
        );
    }

    #[tokio::test]
    async fn every_explicit_point_of_the_layer_is_stopped_at() {
        // (atomic with a conflict first, the update)
        let scenarios = [
            (false, update(|u| u.minimum = Some(60))),
            (true, update(|u| u.minimum = Some(60))),
        ];
        let mut stopped_at = std::collections::BTreeSet::new();
        let apex = zone();
        for (conflict, wanted) in scenarios {
            let build = || {
                let preconditions = if conflict {
                    Preconditions::Atomic
                } else {
                    Preconditions::ReadThenWrite
                };
                let fake = soa_fake(preconditions, ALL);
                fake.with(|s| s.conflict_next_write = conflict);
                fake
            };
            let fake = build();
            let (result, points) = crate::stop::run_probed(&crate::StopSignal::new(), None, || {
                super::update_soa(&fake, &apex, &wanted)
            })
            .await;
            assert_eq!(result.unwrap(), SetOutcome::Replaced);
            let after = fake.fields();
            for j in 0..points.len() {
                let case = format!("conflict {conflict}, stopped at point {j}");
                let fake = build();
                let (result, seen) =
                    crate::stop::run_probed(&crate::StopSignal::new(), Some(j), || {
                        super::update_soa(&fake, &apex, &wanted)
                    })
                    .await;
                let e = result.unwrap_err();
                assert_eq!(e.kind(), ErrorKind::Stopped, "{case}: {e:?}");
                // Every point comes before a write that could be applied.
                assert!(!e.maybe_applied(), "{case}");
                assert_eq!(seen.len(), j + 1, "{case}");
                assert_eq!(seen.last(), points.get(j), "{case}");
                stopped_at.insert(seen[j]);
                fake.with(|s| s.conflict_next_write = false);
                super::update_soa(&fake, &zone(), &wanted).await.unwrap();
                assert_eq!(fake.fields(), after, "{case}: the repeat");
            }
        }
        let points = crate::stop::points_in(file!(), include_str!("soa.rs"));
        assert_eq!(stopped_at, points);
    }

    /// A stop that fires while the write is in flight does not cut the write; the read after
    /// it is cut, and the call ends with `maybe_applied` true. A repeat converges.
    #[tokio::test]
    async fn a_stop_during_the_write_ends_at_the_read_after_it() {
        struct Stopping(Fake, crate::StopSignal);
        impl RrsetBase for Stopping {
            fn provider(&self) -> ProviderId {
                self.0.provider()
            }
            fn capabilities(&self) -> &Capabilities {
                self.0.capabilities()
            }
            fn locks(&self) -> &NameLocks {
                self.0.locks()
            }
        }
        impl SoaBackend for Stopping {
            type SoaContext = SoaFields;
            async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaFields), Error> {
                self.0.read_soa(zone).await
            }
            async fn write_soa(
                &self,
                zone: &DomainName,
                context: &SoaFields,
                current: &SoaFields,
                target: &SoaFields,
                update: &SoaFields,
            ) -> Result<(), Error> {
                let result = self
                    .0
                    .write_soa(zone, context, current, target, update)
                    .await;
                self.1.stop();
                result
            }
        }
        let stop = crate::StopSignal::new();
        let fake = Stopping(soa_fake(Preconditions::ReadThenWrite, ALL), stop.clone());
        let wanted = update(|u| u.minimum = Some(60));
        let e = crate::stop::run(&stop, || async {
            crate::stop::conclude(super::update_soa(&fake, &zone(), &wanted).await)
        })
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Stopped);
        assert!(e.maybe_applied());
        assert_eq!(fake.0.log(), ["read", "write"]);
        assert_eq!(fake.0.fields().minimum, Some(60));
        assert_eq!(
            super::update_soa(&fake.0, &zone(), &wanted).await.unwrap(),
            SetOutcome::Unchanged
        );
    }

    /// A write whose answer is lost is reported with `maybe_applied` as the client said.
    #[tokio::test]
    async fn a_write_without_an_answer_says_it_may_be_applied() {
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.fail_write = true);
        let e = super::update_soa(&fake, &zone(), &update(|u| u.expire = Some(604_800)))
            .await
            .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Transient);
        assert!(e.maybe_applied());
        assert_eq!(fake.log(), ["read", "write"]);
    }

    /// A named serial equal to the one read is no change: it is not named at the write. An RFC
    /// 2136 client that follows the contract then moves the serial itself, and the change is
    /// taken (the review of 2026-12-09, M1: the equal serial was named, the server ignored the
    /// SOA, and the call reported a field not taken).
    #[tokio::test]
    async fn an_equal_serial_is_not_named_at_the_write() {
        let current = initial().serial.unwrap();
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.rfc2136 = true);
        // Without a serial: the client moves it, the minimum is taken.
        assert_eq!(
            super::update_soa(&fake, &zone(), &update(|u| u.minimum = Some(60)))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        let current = current + 1;
        assert_eq!(fake.fields().serial, Some(current));
        // The serial as read named beside a change, as a read-modify-write of `get_soa` names it.
        let mut fields = super::get_soa(&fake, &zone()).await.unwrap();
        fields.minimum = Some(120);
        assert_eq!(
            super::update_soa(&fake, &zone(), &fields).await.unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(
            fake.state.lock().unwrap().sent.as_ref().unwrap().serial,
            None
        );
        assert_eq!(fake.fields().minimum, Some(120));
        assert_eq!(fake.fields().serial, Some(current + 1));
        // The same fields again: nothing to do.
        let again = super::get_soa(&fake, &zone()).await.unwrap();
        assert_eq!(
            super::update_soa(&fake, &zone(), &again).await.unwrap(),
            SetOutcome::Unchanged
        );
    }

    /// The serial is sent only when named: one the provider advanced between the read and the
    /// write (a change at another name of the zone) is not sent back (the review of 2026-12-09,
    /// S1).
    #[tokio::test]
    async fn the_serial_as_read_is_not_sent_back() {
        let current = initial().serial.unwrap();
        let fake = soa_fake(Preconditions::ReadThenWrite, ALL);
        fake.with(|s| s.bump_before_write = true);
        assert_eq!(
            super::update_soa(&fake, &zone(), &update(|u| u.minimum = Some(60)))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.fields().serial, Some(current + 1));
        assert_eq!(fake.fields().minimum, Some(60));
    }

    /// The TTL of the SOA rrset: the provider's default cannot be requested, and a read that
    /// reports it (an SOA rrset without a TTL of its own) does not stand in the way of an update
    /// of a number or of another field.
    #[tokio::test]
    async fn the_provider_default_ttl_of_the_soa() {
        let mut caps = caps(Preconditions::ReadThenWrite, ALL);
        caps.provider_default_ttl = crate::meta::ProviderDefaultTtl::Requestable;
        let fake = Fake {
            caps,
            ..soa_fake(Preconditions::ReadThenWrite, ALL)
        };
        let e = super::update_soa(
            &fake,
            &zone(),
            &update(|u| u.ttl = Some(RrsetTtl::ProviderDefault)),
        )
        .await
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::InvalidInput);
        assert!(fake.log().is_empty());
        fake.with(|s| s.fields.ttl = Some(RrsetTtl::ProviderDefault));
        assert_eq!(
            super::update_soa(&fake, &zone(), &update(|u| u.minimum = Some(60)))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.fields().ttl, Some(RrsetTtl::ProviderDefault));
        assert_eq!(
            super::update_soa(&fake, &zone(), &update(|u| u.ttl = Some(ttl(600))))
                .await
                .unwrap(),
            SetOutcome::Replaced
        );
        assert_eq!(fake.fields().ttl, Some(ttl(600)));
    }

    /// Calls of a client run through `Call::observe`, which takes a permit of the client's cap.
    /// The layer takes no second one: three updates at a cap of one all complete.
    #[tokio::test(start_paused = true)]
    async fn updates_at_a_cap_of_one_do_not_wait_for_each_other_for_ever() {
        use crate::admission::{Admission, Admitted};
        use crate::operation::Call;
        use crate::provider::{CheckReport, Provider};

        struct Capped(Fake, Admission);
        impl RrsetBase for Capped {
            fn provider(&self) -> ProviderId {
                self.0.provider()
            }
            fn capabilities(&self) -> &Capabilities {
                self.0.capabilities()
            }
            fn locks(&self) -> &NameLocks {
                self.0.locks()
            }
        }
        impl SoaBackend for Capped {
            type SoaContext = SoaFields;
            async fn read_soa(&self, zone: &DomainName) -> Result<(SoaFields, SoaFields), Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.0.read_soa(zone).await
            }
            async fn write_soa(
                &self,
                zone: &DomainName,
                context: &SoaFields,
                current: &SoaFields,
                target: &SoaFields,
                update: &SoaFields,
            ) -> Result<(), Error> {
                tokio::time::sleep(Duration::from_millis(10)).await;
                self.0
                    .write_soa(zone, context, current, target, update)
                    .await
            }
        }
        impl Admitted for Capped {
            fn admission(&self) -> &Admission {
                &self.1
            }
            fn timing(&self) -> crate::bounds::Timing {
                crate::bounds::Timing::new(&self.1)
            }
        }
        impl Provider for Capped {
            fn id(&self) -> ProviderId {
                ProviderId::Rfc2136
            }
            async fn check<'a>(
                &self,
                _zones: impl IntoIterator<Item = &'a DomainName> + Send,
            ) -> Result<CheckReport, Error> {
                Ok(CheckReport::new(true, Vec::new()))
            }
        }
        let client = Capped(
            soa_fake(Preconditions::ReadThenWrite, ALL),
            Admission::with(
                std::num::NonZeroUsize::new(1),
                Duration::from_secs(30),
                Duration::from_secs(10),
            ),
        );
        let apex = zone();
        let run = |minimum: u32| {
            let (client, apex) = (&client, &apex);
            async move {
                let wanted = update(|u| u.minimum = Some(minimum));
                Call::update_soa(apex)
                    .observe(client, || super::update_soa(client, apex, &wanted))
                    .await
            }
        };
        let all = async { tokio::join!(run(60), run(120), run(180)) };
        let (a, b, c) = tokio::time::timeout(Duration::from_secs(3600), all)
            .await
            .expect("an update did not return at a cap of one");
        for result in [a, b, c] {
            assert_eq!(result.unwrap(), SetOutcome::Replaced);
        }
        assert_eq!(client.0.log().len(), 9);
    }
}
