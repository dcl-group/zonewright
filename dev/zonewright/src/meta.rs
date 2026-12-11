//! Provider metadata and capabilities (design section 2.5).
//!
//! Metadata is static data, present for every provider in every build, so an application can
//! show a configuration form or decide what to offer for a provider whose client is not compiled
//! in. Capabilities describe this version of the crate: an operation whose client code is not
//! written yet is reported as unsupported.

use std::time::Duration;

use crate::error::Operation;
use crate::id::ProviderId;
use crate::record::{RecordType, RrsetTtl, SoaField};

/// Extra checks an application can opt into when waiting for a DNS change.
///
/// The default is zero for both fields: no stability window or recursive check.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReadinessPolicy {
    /// Minimum time from the completion of the first agreeing round in a window to the
    /// start of a later agreeing round. Zero needs only one agreeing round.
    pub stable_for: Duration,
    /// Number of configured recursive resolver endpoints that must all agree. The first
    /// endpoints in configuration order are used throughout the wait; zero skips the check.
    pub required_resolvers: usize,
}

impl ReadinessPolicy {
    pub(crate) const DISABLED: Self = Self::new(Duration::ZERO, 0);

    /// A policy with this stability window and number of required resolvers.
    #[must_use]
    pub const fn new(stable_for: Duration, required_resolvers: usize) -> Self {
        Self {
            stable_for,
            required_resolvers,
        }
    }
}

/// Static description of a provider.
#[derive(Debug)]
#[non_exhaustive]
pub struct ProviderMeta {
    /// The provider.
    pub id: ProviderId,
    /// Human-readable name, as in `PROVIDERS.md`.
    pub name: &'static str,
    /// True only for providers listed under "Verified against the live API" in `PROVIDERS.md`.
    pub verified: bool,
    /// How long the application should be prepared to wait for a change to reach all name
    /// servers, when the provider is known to need more or less than usual. `None`: no
    /// provider-specific value; the application uses its own default.
    pub default_propagation_timeout: Option<Duration>,
    /// Every key of the settings object and of the credentials object.
    pub fields: &'static [ConfigField],
    /// The rules of the provider's configuration that involve more than one key: which keys
    /// are alternatives and which belong together. Empty for most providers. Every rule here is
    /// one the client enforces when it is built ([`Error::Config`](crate::Error::Config)); a
    /// generated form uses the list to show the choice and to refuse an incomplete form before
    /// it is sent. See [`FieldConstraint`] for what "given" means.
    pub constraints: &'static [FieldConstraint],
    /// What the provider's client in this version of the crate can do.
    pub capabilities: Capabilities,
}

impl ProviderMeta {
    /// Extra DNS checks recommended after publishing a record at this provider. This does
    /// not change ordinary waits or set their timeout. For a CNAME, use the provider of
    /// the target where the record was written.
    #[must_use]
    pub const fn recommended_readiness(&self) -> ReadinessPolicy {
        // Yandex 360 returned negative answers after serving both TXT values (see its
        // propagation timeout observations). The window is a precaution, not a TTL.
        match self.id {
            ProviderId::Yandex360 => ReadinessPolicy::new(Duration::from_secs(60), 2),
            _ => ReadinessPolicy::DISABLED,
        }
    }

    /// The field with this key, if any.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&'static ConfigField> {
        self.fields.iter().find(|field| field.key == key)
    }

    /// The [`constraints`](ProviderMeta::constraints) that do not hold when exactly the keys in
    /// `given` are given, in the order of the list; nothing when all of them hold. `given` holds
    /// keys of the settings object and of the credentials object alike; a key that is no field
    /// of the provider is ignored.
    ///
    /// For a form that validates before it sends: a configuration with a violated constraint is
    /// refused when the client is built. The reverse does not hold. A configuration that keeps
    /// every constraint can still be refused, for a missing required key or a value that is
    /// not acceptable.
    pub fn violated_constraints<'a>(
        &self,
        given: &'a [&'a str],
    ) -> impl Iterator<Item = &'static FieldConstraint> + use<'a> {
        let constraints: &'static [FieldConstraint] = self.constraints;
        constraints
            .iter()
            .filter(move |constraint| !constraint.holds(given))
    }
}

/// A rule of a provider's configuration that involves more than one key
/// ([`ProviderMeta::constraints`]).
///
/// Every key a constraint names is an optional field ([`ConfigField::required`] false) of the
/// provider; the keys of one constraint can be settings keys, credentials keys or both.
///
/// A key is given when its object holds it with a value other than `null`. Two refinements, as
/// the clients read their configuration: a [`FieldKind::Json`] field whose document is empty
/// (`{}`) is not given, and an empty string is given (and then refused for its own reason), so a
/// form leaves an empty input out of the object instead of sending `""`.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. A constraint an application does not know cannot be
/// checked by it: the safe reading is to treat it as holding, show the fields it names
/// ([`FieldConstraint::keys`]) as the ordinary optional fields they are, and rely on the error
/// of building the client, which states the rule in words. [`FieldConstraint::holds`] knows
/// every variant of the version it is compiled with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldConstraint {
    /// Exactly one of these keys is given: the keys are alternatives, and one of them is
    /// needed.
    ExactlyOne(&'static [&'static str]),
    /// At least one of these keys is given; several may be.
    AtLeastOne(&'static [&'static str]),
    /// These keys are given together or not at all.
    AllOrNone(&'static [&'static str]),
}

impl FieldConstraint {
    /// The keys the constraint is about, at least two.
    #[must_use]
    pub const fn keys(&self) -> &'static [&'static str] {
        match *self {
            FieldConstraint::ExactlyOne(keys)
            | FieldConstraint::AtLeastOne(keys)
            | FieldConstraint::AllOrNone(keys) => keys,
        }
    }

    /// The constraint holds when exactly the keys in `given` are given. Keys the constraint
    /// does not name are ignored, and so is a key listed twice.
    #[must_use]
    pub fn holds(&self, given: &[&str]) -> bool {
        let keys = self.keys();
        let count = keys.iter().filter(|key| given.contains(key)).count();
        match self {
            FieldConstraint::ExactlyOne(_) => count == 1,
            FieldConstraint::AtLeastOne(_) => count >= 1,
            FieldConstraint::AllOrNone(_) => count == 0 || count == keys.len(),
        }
    }
}

/// One key of a provider's settings or credentials object.
#[derive(Debug)]
#[non_exhaustive]
pub struct ConfigField {
    /// Key in the JSON object: the credentials object when `secret`, else the settings object.
    pub key: &'static str,
    /// The value belongs in the credentials object, which the application stores encrypted.
    pub secret: bool,
    /// The key must be present.
    pub required: bool,
    /// What kind of value the key takes.
    pub kind: FieldKind,
    /// Default as text, for display. `None` for required fields and for fields with no default.
    pub default: Option<&'static str>,
    /// English label.
    pub label: &'static str,
    /// English help text, one sentence.
    pub help: &'static str,
    /// Rarely changed (endpoint overrides, polling intervals).
    pub advanced: bool,
}

/// The kind of value a [`ConfigField`] takes.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`: a later version can add a kind. An application that meets
/// a kind it does not know cannot tell what JSON value the key takes (a string, a number,
/// something else), so it cannot build a valid one. The safe reading is "not offered": do not
/// render the field and do not send the key. For an optional field that is all there is to do:
/// the default applies. For a required field it means that the form cannot configure this
/// provider, which the application should say instead of sending a configuration without the
/// key. Rendering an unknown kind as a text input is not safe: the value would be sent as a
/// string where the client may expect another JSON type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldKind {
    /// A short string.
    Text,
    /// Long or multi-line text that is not a JSON document (a PEM block). The value is a
    /// string; line breaks are part of it.
    Multiline,
    /// A URL. A client sends its credentials to such a URL: let only someone trusted with the
    /// credentials set it.
    Url,
    /// An integer within the bounds, inclusive.
    ///
    /// Both bounds are integers an IEEE 754 double holds exactly: they lie within
    /// -(2^53 - 1) ..= 2^53 - 1 ([`FieldKind::MAX_SAFE_INTEGER`]), so a consumer that reads
    /// numbers as doubles (a browser's `JSON.parse`) gets the bounds as stated. Where the range
    /// a client accepts reaches further, the metadata states the bound it can state, and a
    /// value beyond it is outside what a generated form offers.
    Integer {
        /// Smallest accepted value.
        min: i64,
        /// Largest accepted value.
        max: i64,
    },
    /// A JSON document of the given shape: a key file, a map of names to identifiers.
    ///
    /// The value of the key is a string that holds the document's text, as the operator pasted
    /// it; every field of this kind accepts that. A form renders a multi-line input and can
    /// check, before it sends, that the text parses as JSON and has the shape. What the
    /// document must contain is in [`ConfigField::help`] and in the rustdoc of the provider's
    /// settings or credentials type, which also says where the document is accepted as a JSON
    /// value in place of the string.
    Json {
        /// What the document's top level is.
        shape: JsonShape,
    },
    /// A TTL ([`RrsetTtl`](crate::RrsetTtl)): a number of seconds within the bounds, inclusive,
    /// and, when `provider_default` is true, also the string `"provider_default"`. Every key
    /// named `ttl` has this kind.
    Ttl {
        /// Smallest accepted number of seconds.
        min: u32,
        /// Largest accepted number of seconds.
        max: u32,
        /// The value `"provider_default"` is accepted: new rrsets get the provider's default
        /// TTL. Equal to [`ProviderDefaultTtl::can_request`] of the provider's capabilities.
        provider_default: bool,
    },
}

impl FieldKind {
    /// 2^53 - 1 (9007199254740991), JavaScript's `Number.MAX_SAFE_INTEGER`: every integer up
    /// to it, and down to its negation, is held exactly by an IEEE 754 double and told apart
    /// from its neighbors. No bound of a [`FieldKind::Integer`] is larger, and none is smaller
    /// than its negation.
    pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
}

/// The top level of the document a [`FieldKind::Json`] field takes.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. For a shape an application does not know, the safe reading
/// is "any JSON document": check only that the text parses, and leave the rest to the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum JsonShape {
    /// A JSON object.
    Object,
    /// A JSON object, or an array of objects.
    ObjectOrArray,
}

/// What a provider's client can do in this version of the crate.
///
/// Capabilities are per provider, not per client instance, and are the same whether or not the
/// provider's feature is enabled. An operation whose flag is false returns
/// [`Error::Unsupported`](crate::Error::Unsupported) before any network request.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Capabilities {
    /// [`Provider::list_zones`](crate::Provider::list_zones) is offered.
    pub list_zones: bool,
    /// [`Provider::list_rrsets`](crate::Provider::list_rrsets) is offered.
    pub list_rrsets: bool,
    /// [`Provider::get_rrset`](crate::Provider::get_rrset) is offered.
    pub get_rrset: bool,
    /// [`Provider::set_rrset`](crate::Provider::set_rrset) is offered.
    pub set_rrset: bool,
    /// [`Provider::delete_rrset`](crate::Provider::delete_rrset) is offered.
    pub delete_rrset: bool,
    /// [`Provider::add_txt_value`](crate::Provider::add_txt_value) is offered.
    pub add_txt_value: bool,
    /// [`Provider::remove_txt_value`](crate::Provider::remove_txt_value) is offered.
    pub remove_txt_value: bool,
    /// Types the record-level operations accept.
    ///
    /// DS is no exception: a client writes DS rrsets where [`Capabilities::can_write`] of
    /// [`RecordType::DS`] holds. A DS rrset is data of the parent zone, at the name of a
    /// delegation, so [`Provider::set_rrset`](crate::Provider::set_rrset) of one at the zone
    /// apex is [`Error::InvalidInput`](crate::Error::InvalidInput) at every provider (design
    /// section 3.4, `docs/design/03-semantics.md` in the repository).
    pub record_types: TypeSet,
    /// Types within `record_types` that can be read but not written.
    pub read_only_types: &'static [RecordType],
    /// The TXT value operations accept only [`Txt::is_plain`](crate::Txt::is_plain) values:
    /// how the provider's API treats spaces, quotes, backslashes and bytes outside printable
    /// ASCII in TXT data is not established, so the client does not guess an encoding. Another
    /// value is [`Error::InvalidInput`](crate::Error::InvalidInput) before any request.
    ///
    /// The flag is also what an application has to go by for
    /// [`Provider::set_rrset`](crate::Provider::set_rrset) of a TXT set, whose limits no flag
    /// states exactly. Where it is true, an application that wants to know before it tries
    /// treats a TXT value whose canonical text needs a backslash escape (a `"`, a `\` or a
    /// byte outside printable ASCII in the value) as one the client does not write: a client
    /// whose encoding of such a value is not established refuses a new one with `InvalidInput`
    /// ("the provider's encoding of this record data is not established"), after the
    /// operation's read and before any write.
    /// Where the flag is false, the client has an established encoding for such values at both
    /// levels. At either setting a client can have further limits of its own (the length of a
    /// value, for example), which the provider's notes in `PROVIDERS.md` state and which are
    /// refused in the same way. A plain value is written by every client that
    /// writes TXT.
    pub txt_plain_only: bool,
    /// What the TXT value operations guarantee against writers outside this process.
    pub txt_values: ValueGuarantee,
    /// How a write's precondition is checked.
    pub preconditions: Preconditions,
    /// Replacing an rrset is one request at the provider. False where the API works with
    /// individual records (or individual values) and a replacement is several requests, and
    /// where the API cannot replace a set at all. For a provider without record-level operations
    /// in this crate, the flag says what a set replacement is at the provider's API.
    pub atomic_rrset_write: bool,
    /// How TTLs can be set.
    ///
    /// A bound is not always the provider's. Where the provider's documentation states no range,
    /// or only one end of it, the client sets the bound itself, and a TTL outside it is refused
    /// before any request although the provider might accept it. The provider's notes in
    /// `PROVIDERS.md` in the repository and the rustdoc of the client's `ttl` setting say where
    /// a range is the client's own.
    pub ttl: TtlSupport,
    /// Whether an rrset can have the provider's default TTL instead of an explicit one
    /// ([`RrsetTtl::ProviderDefault`](crate::RrsetTtl::ProviderDefault)), and whether a write can
    /// ask for it (design section 3.6, `docs/design/03-semantics.md` in the repository).
    pub provider_default_ttl: ProviderDefaultTtl,
    /// Writes complete through a provider-side operation that the client polls.
    pub asynchronous: bool,
    /// [`Provider::list_rrsets`](crate::Provider::list_rrsets) is a zone transfer (AXFR, RFC
    /// 5936) from a DNS server, not a listing call of a provider's API (RFC 2136). A transfer
    /// carries the whole zone, needs a permission of its own at the server (the key must be
    /// allowed to transfer the zone), and is an event a server's operator may log, alert on or
    /// refuse, so an application may want to warn before it lists, or to list rarely. No other
    /// operation of such a client transfers the zone: `get_rrset` and the reads inside the
    /// writes are ordinary queries.
    ///
    /// False: the listing is an ordinary read of the provider's API. Also false where
    /// `list_rrsets` is not offered.
    pub list_is_transfer: bool,
    /// Dropping the future of a call before it completes leaves nothing behind that later calls
    /// do not settle on their own.
    ///
    /// True: a dropped call is like a call that failed with
    /// [`Error::maybe_applied`](crate::Error::maybe_applied) true. A write may have been
    /// carried out in full, in part or not at all, and repeating the call reads what is there
    /// and converges on the requested state. An application may put its own timeout around a
    /// call and drop it.
    ///
    /// False: a write that is dropped after its first request was sent can leave something
    /// behind that a repeat of the call does not settle: at nic.ru the zone is left in a state
    /// in which the client refuses every later operation in it, reads included, until a person
    /// repairs the zone at the provider. An application must not drop such a call: it stops it
    /// with a [`StopSignal`](crate::StopSignal) through [`Stoppable`](crate::Stoppable), which
    /// ends the call only at a safe point and settles what it staged, or lets the call run to its
    /// end in a task of its own that nothing cancels. The one such provider is nic.ru.
    ///
    /// At nic.ru the edits are staged and published by a commit that covers the whole zone; a
    /// dropped write can leave its edits staged, the client cannot show afterwards that the staged
    /// changes are its own, and it does not commit or roll back changes that may be another
    /// writer's: every operation in the zone is `Error::Rejected` until the staged changes are
    /// committed or rolled back, by the application with
    /// [`Provider::settle_staged`](crate::Provider::settle_staged) (see
    /// [`staged_changes`](Capabilities::staged_changes)) or by hand. A call that runs to its end
    /// settles what it staged, by its commit or by a rollback, and leaves that state behind only
    /// when a request of it and the listing that should establish its outcome both fail.
    ///
    /// Where the flag is false it holds for every call, not only for the writes: a read at
    /// nic.ru first commits or rolls back what an unfinished write of this process left staged,
    /// so it can be the call that is dropped part-way.
    pub cancel_safe: bool,
    /// [`Provider::check`](crate::Provider::check) and
    /// [`Provider::list_zones`](crate::Provider::list_zones) may be dropped at any point: they
    /// touch no state of the provider and none of the client's process-local state but the
    /// token cache, whose fetch leaves nothing behind when dropped. True for every provider,
    /// also where [`cancel_safe`](Capabilities::cancel_safe) is false: at nic.ru these two calls
    /// exchange a token and list the zones, and touch neither staged changes nor marks. The
    /// flag exists so that an application can rely on it per call, and so that a later client
    /// for which it does not hold says so.
    pub check_and_list_zones_cancel_safe: bool,
    /// The provider stages changes that a separate commit publishes, so that a zone can hold
    /// staged, uncommitted changes, possibly another writer's, which a commit publishes and a
    /// rollback discards together with the client's own (hard rule 2). Where true,
    /// [`Provider::staged_state`](crate::Provider::staged_state) reads that state and
    /// [`Provider::settle_staged`](crate::Provider::settle_staged) resolves it; where false
    /// both are [`Error::Unsupported`](crate::Error::Unsupported) before any request, like any
    /// operation a client does not offer. True only for nic.ru.
    pub staged_changes: bool,
    /// Records the provider itself puts at a name when the client creates a record there.
    /// Empty: the provider adds nothing, so after a write the name holds what was written and
    /// what other writers put there.
    ///
    /// Not empty: a create can leave, beside the record asked for, the records listed here,
    /// each when its [`ProviderAddedRecord::when`] holds. The client never removes them: it
    /// deletes no record it did not write. An application that wants the name to hold only its
    /// own records reads the rrsets of the name after the create
    /// ([`Provider::get_rrset`](crate::Provider::get_rrset) of the listed type), and removes
    /// what it does not want with
    /// [`Provider::remove_txt_value`](crate::Provider::remove_txt_value) (a TXT value) or
    /// [`Provider::delete_rrset`](crate::Provider::delete_rrset) (the whole rrset), or tells
    /// its operator. A record of the listed type and data at that name can also be another
    /// writer's: what the read shows is all the client knows.
    ///
    /// The one such provider is Timeweb Cloud: a create at a name that needs a new subdomain
    /// leaves the TXT record `v=spf1 include:_spf.timeweb.ru ~all` there, whatever type was
    /// created. A receiver that checks SPF for a mail host created so evaluates that record, and
    /// a CNAME created so has that record beside it, so the client refuses later writes of the
    /// CNAME set until the TXT rrset is gone.
    pub provider_added_records: &'static [ProviderAddedRecord],
    /// Whether TXT records can be read and written in the kept reading
    /// ([`TxtBoundaries::Kept`](crate::TxtBoundaries::Kept)): through
    /// [`Provider::get_rrset_with`](crate::Provider::get_rrset_with),
    /// [`Provider::list_rrsets_with`](crate::Provider::list_rrsets_with), and
    /// [`Provider::set_rrset`](crate::Provider::set_rrset) or
    /// [`Provider::delete_rrset`](crate::Provider::delete_rrset) of a set of that reading. Where it
    /// is [`TxtBoundarySupport::NotKept`], each of them is
    /// [`Error::Unsupported`](crate::Error::Unsupported) with the part
    /// [`OperationPart::TxtBoundariesKept`](crate::OperationPart::TxtBoundariesKept) before any
    /// request.
    pub txt_boundaries: TxtBoundarySupport,
    /// [`Provider::get_soa`](crate::Provider::get_soa) is offered.
    pub get_soa: bool,
    /// [`Provider::update_soa`](crate::Provider::update_soa) is offered.
    pub update_soa: bool,
    /// The fields `update_soa` can change; empty exactly where `update_soa` is false. A named
    /// field outside the list is [`Error::Unsupported`](crate::Error::Unsupported) with the
    /// part [`OperationPart::SoaField`](crate::OperationPart::SoaField) before any request.
    /// Where one member of the provider's API sets two fields at once, both are listed and an
    /// update names both, with one value, or neither (Gcore and DigitalOcean: MINIMUM and the
    /// TTL); one of them named alone is [`Error::InvalidInput`](crate::Error::InvalidInput)
    /// before any request, as the client's documentation states.
    pub soa_fields: &'static [SoaField],
    /// The fields of `soa_fields` the provider takes only on some plans of an account. A write
    /// of such a field that the account's plan does not allow is refused by the provider
    /// ([`Error::Rejected`](crate::Error::Rejected)), or found by the read after the write.
    pub soa_fields_by_plan: &'static [SoaField],
    /// Who moves the SOA serial when the zone changes.
    pub soa_serial: SoaSerial,
    /// Whether [`Provider::set_rrset`](crate::Provider::set_rrset) can write the NS rrset at the
    /// zone apex.
    pub apex_ns: ApexNs,
}

/// Whether a client reads and writes TXT records as their character-strings
/// ([`Capabilities::txt_boundaries`]).
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`; an application reads an unknown variant as `NotKept`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxtBoundarySupport {
    /// The client writes each string as given and reads each as listed, and the provider was
    /// seen to store, list and serve them as written. A string form not seen is
    /// [`Error::InvalidInput`](crate::Error::InvalidInput) after the read and before any write;
    /// the provider's notes in `PROVIDERS.md` list the forms.
    Kept,
    /// The kept reading is not offered; every operation of it is
    /// [`Error::Unsupported`](crate::Error::Unsupported) before any request.
    NotKept,
}

/// Who moves the SOA serial of a zone ([`Capabilities::soa_serial`]).
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`; an application reads an unknown variant as `Unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SoaSerial {
    /// The provider advances it with every change of the zone.
    Provider,
    /// The provider never changes it; an application that serves secondaries sets it with
    /// [`Provider::update_soa`](crate::Provider::update_soa) (where
    /// [`SoaField::Serial`] is in [`Capabilities::soa_fields`]).
    Application,
    /// The crate does not state it: the sources do not say, it depends on the server (RFC
    /// 2136), or it is not recorded for the provider yet.
    Unknown,
}

/// Whether the NS rrset at the zone apex can be written ([`Capabilities::apex_ns`]).
///
/// The apex NS set says which servers answer for the zone. A wrong set can make the zone
/// unreachable, and the crate never compares it with the delegation in the parent zone, which
/// is not the provider's. Where it is writable, [`Provider::set_rrset`](crate::Provider::set_rrset)
/// writes it only under [`Expect::Matches`](crate::Expect::Matches);
/// [`Provider::delete_rrset`](crate::Provider::delete_rrset) of it is
/// [`Error::InvalidInput`](crate::Error::InvalidInput) at every provider.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`; an application reads an unknown variant as `NotWritable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApexNs {
    /// `set_rrset` of it is [`Error::Unsupported`](crate::Error::Unsupported) with the part
    /// [`OperationPart::ApexNs`](crate::OperationPart::ApexNs) before any request.
    NotWritable,
    /// `set_rrset` replaces it, under `Expect::Matches`; `Expect::Any` and `Expect::Absent` are
    /// [`Error::InvalidInput`](crate::Error::InvalidInput) before any request.
    Writable,
    /// As `Writable`, and the set must keep the name servers the provider assigned to the zone;
    /// a set without them is [`Error::InvalidInput`](crate::Error::InvalidInput) after the read
    /// and before any write.
    WritableKeepingProviderServers,
}

impl ApexNs {
    /// A `set_rrset` of the apex NS rrset can be made (under `Expect::Matches`).
    #[must_use]
    pub const fn is_writable(self) -> bool {
        !matches!(self, ApexNs::NotWritable)
    }
}

/// A record the provider puts at a name of its own accord, when the client creates a record
/// there ([`Capabilities::provider_added_records`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProviderAddedRecord {
    /// The type of the record.
    pub rtype: RecordType,
    /// The record's data in canonical zone-file text form, as
    /// [`RecordData::as_str`](crate::RecordData::as_str) of a read gives it, so that it compares
    /// directly with a member of the rrset read at the name; for TXT, the value of
    /// [`Txt::from_data`](crate::Txt::from_data) of that member is what
    /// [`Provider::remove_txt_value`](crate::Provider::remove_txt_value) takes. `None` where the
    /// provider's data is not fixed or not known: then every record of the type at the name may
    /// be the provider's.
    pub data: Option<&'static str>,
    /// When the provider adds it.
    pub when: AddedWhen,
}

/// When a provider adds a [`ProviderAddedRecord`].
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. The safe reading of a variant an application does not know
/// is "the provider's records may appear at any name the client creates a record at": read the
/// name after creating it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddedWhen {
    /// At a name that needed a new subdomain of the provider: the client added the subdomain
    /// before its create, and the provider put the record there with it. It arrives before the
    /// record asked for, and with the first record of any type the client creates at the name
    /// ([`Provider::set_rrset`](crate::Provider::set_rrset) or
    /// [`Provider::add_txt_value`](crate::Provider::add_txt_value)).
    ///
    /// At Timeweb Cloud, a name needs a new subdomain when it is below the zone, its leftmost
    /// label does not begin with an underscore, and it is not a subdomain yet; a wildcard name
    /// needs one of its own. The zone's own name, a name that already is a subdomain (a subdomain
    /// stays when its last record is deleted), and a name whose leftmost label begins
    /// with an underscore, a DNS-01 challenge name among them, get no such record. The client
    /// emits a `tracing` event at level `INFO` when it has added a subdomain.
    NewSubdomain,
}

impl Capabilities {
    /// The operation is offered. [`Operation::Check`] is always offered:
    /// [`Provider::check`](crate::Provider::check) has no default body, so every client implements
    /// it.
    #[must_use]
    pub fn supports(&self, operation: Operation) -> bool {
        match operation {
            Operation::Check => true,
            Operation::ListZones => self.list_zones,
            Operation::ListRrsets => self.list_rrsets,
            Operation::GetRrset => self.get_rrset,
            Operation::SetRrset => self.set_rrset,
            Operation::DeleteRrset => self.delete_rrset,
            Operation::AddTxtValue => self.add_txt_value,
            Operation::RemoveTxtValue => self.remove_txt_value,
            Operation::StagedState | Operation::SettleStaged => self.staged_changes,
            Operation::GetSoa => self.get_soa,
            Operation::UpdateSoa => self.update_soa,
        }
    }

    /// `update_soa` can change `field`: it is in [`Capabilities::soa_fields`].
    #[must_use]
    pub fn can_update_soa(&self, field: SoaField) -> bool {
        self.update_soa && self.soa_fields.contains(&field)
    }

    /// TXT records can be read and written in the kept reading.
    #[must_use]
    pub fn keeps_txt_boundaries(&self) -> bool {
        matches!(self.txt_boundaries, TxtBoundarySupport::Kept)
    }

    /// The record-level read operations accept this type: it is in `record_types` and is not a
    /// query or meta type.
    #[must_use]
    pub fn can_read(&self, rtype: RecordType) -> bool {
        if rtype.is_meta() {
            return false;
        }
        match self.record_types {
            TypeSet::Listed(types) => types.contains(&rtype),
            TypeSet::AnyWithCode => rtype.code().is_some(),
        }
    }

    /// The record-level write operations accept this type: it can be read and is not in
    /// `read_only_types`.
    #[must_use]
    pub fn can_write(&self, rtype: RecordType) -> bool {
        self.can_read(rtype) && !self.read_only_types.contains(&rtype)
    }

    /// A write can ask for this TTL: a number within [`Capabilities::ttl`], or the provider's
    /// default where [`ProviderDefaultTtl::can_request`] holds. A write that asks for another
    /// TTL is [`Error::InvalidInput`](crate::Error::InvalidInput) before any request. At a
    /// [`ProviderDefaultTtl::ForNewRecords`] provider, a write that would turn an explicit TTL
    /// into the default is refused after its read all the same.
    #[must_use]
    pub fn accepts_ttl(&self, ttl: RrsetTtl) -> bool {
        match ttl {
            RrsetTtl::Explicit(ttl) => self.ttl.accepts(ttl.as_secs()),
            RrsetTtl::ProviderDefault => self.provider_default_ttl.can_request(),
        }
    }
}

/// A set of record types.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. [`Capabilities::can_read`] and [`Capabilities::can_write`]
/// answer for every variant of the version they are compiled with, so an application that asks
/// them never meets an unknown one. An application that matches on the enum itself reads a
/// variant it does not know as "no type is known to be supported" and offers no record-level
/// operation for the provider: "not offered" is the right reading here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TypeSet {
    /// Exactly these types. An empty list: no record-level support.
    Listed(&'static [RecordType]),
    /// Every type that has a type code and a wire form (a protocol-level client such as RFC
    /// 2136).
    AnyWithCode,
}

/// How a write's precondition ([`Expect`](crate::Expect)) is checked.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. The safe reading of a variant an application does not know
/// is the weaker guarantee, [`Preconditions::ReadThenWrite`]: assume that a change by another
/// writer between the read and the write is not detected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Preconditions {
    /// The provider checks the precondition in the same request that writes.
    Atomic,
    /// The client reads, compares and then writes; a change by another writer between the read
    /// and the write is not detected.
    ReadThenWrite,
}

/// How TTLs can be set at a provider.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. [`TtlSupport::accepts`] and [`Capabilities::accepts_ttl`]
/// answer for every variant of the version they are compiled with. An application that matches
/// on the enum itself reads a variant it does not know as "no TTL can be asked for": it writes
/// sets that state no TTL (`None`), which every client accepts (an existing rrset keeps its
/// TTL, a new one gets the client's `ttl` setting), and offers no TTL input. "Not offered" is
/// the right reading for the TTL input, not for the write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TtlSupport {
    /// One TTL per rrset, within the given bounds (seconds).
    PerRrset {
        /// Smallest accepted TTL.
        min: u32,
        /// Largest accepted TTL.
        max: u32,
    },
    /// The API stores a TTL on every record. The crate writes the same TTL to all records of an
    /// rrset and reports the smallest one it reads; a requested TTL counts as already set only
    /// when every record has it.
    PerRecord {
        /// Smallest accepted TTL.
        min: u32,
        /// Largest accepted TTL.
        max: u32,
    },
    /// The provider chooses the TTL; a requested number is refused, and the provider's default
    /// is the only TTL a write can ask for.
    NotSettable,
}

impl TtlSupport {
    /// A requested TTL of `secs` seconds is accepted.
    #[must_use]
    pub fn accepts(&self, secs: u32) -> bool {
        match *self {
            TtlSupport::PerRrset { min, max } | TtlSupport::PerRecord { min, max } => {
                (min..=max).contains(&secs)
            }
            TtlSupport::NotSettable => false,
        }
    }
}

/// Whether an rrset can have no explicit TTL at a provider, the provider's default applying instead
/// (an "automatic" TTL, a zone default that applies while none is stored, or a TTL the provider
/// always chooses itself), and what a write can do about it (design section 3.6,
/// `docs/design/03-semantics.md` in the repository).
///
/// Where the provider's default exists, an rrset that has it reads as
/// [`RrsetTtl::ProviderDefault`](crate::RrsetTtl::ProviderDefault), and a write that states no
/// TTL keeps it. A write that asks for the provider's default where this does not allow it is
/// [`Error::InvalidInput`](crate::Error::InvalidInput), and a `ttl` setting that asks for it is
/// [`Error::Config`](crate::Error::Config).
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. The methods below answer for every variant of the version
/// they are compiled with. An application that matches on the enum itself reads a variant it
/// does not know like [`ProviderDefaultTtl::Absent`] for what it asks (it never requests the
/// provider's default) and stays prepared for a read that reports
/// [`RrsetTtl::ProviderDefault`](crate::RrsetTtl::ProviderDefault).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProviderDefaultTtl {
    /// Every rrset has an explicit TTL. No read reports the provider's default, and every
    /// request for it is refused before any network request. A write that states no TTL keeps
    /// the TTL as read and gives a new rrset the client's `ttl` setting; where a read cannot
    /// state the TTL, the write sends the provider's value back where the client has it, and
    /// the `ttl` setting otherwise.
    Absent,
    /// An rrset can have the provider's default, and a write can ask for it where it creates
    /// records: a new rrset, or a value added to an rrset that has the default. The provider's
    /// API does not establish how an explicit TTL of an existing record is turned into the
    /// default, so a write that would have to do that is refused after its read and before any
    /// write.
    ForNewRecords,
    /// An rrset can have the provider's default, and every write can ask for it, also to turn
    /// an explicit TTL into it. Also the value of every provider whose TTL is
    /// [`TtlSupport::NotSettable`]: the provider's default is the only TTL there is.
    Requestable,
}

impl ProviderDefaultTtl {
    /// An rrset can have the provider's default TTL, and a read reports it.
    #[must_use]
    pub const fn exists(self) -> bool {
        !matches!(self, ProviderDefaultTtl::Absent)
    }

    /// A write, and the `ttl` setting, can ask for the provider's default for the records it
    /// creates.
    #[must_use]
    pub const fn can_request(self) -> bool {
        !matches!(self, ProviderDefaultTtl::Absent)
    }

    /// A write can turn an explicit TTL of an existing rrset or record into the provider's
    /// default.
    #[must_use]
    pub const fn can_replace_explicit(self) -> bool {
        matches!(self, ProviderDefaultTtl::Requestable)
    }
}

/// How far "a TXT value operation never overwrites or deletes a foreign value" holds when
/// someone outside this process writes to the same rrset at the same time
/// (design section 3.5, `docs/design/03-semantics.md` in the repository).
///
/// Whether the TXT value operations are offered is said by [`Capabilities::add_txt_value`] and
/// [`Capabilities::remove_txt_value`], not by this enum.
///
/// # Unknown variants
///
/// The enum is `#[non_exhaustive]`. The safe reading of a variant an application does not know
/// is the weakest guarantee: assume that a value added by a writer outside the process at the
/// same time can be lost ([`ValueGuarantee::ReadThenWrite`]) and that a value written earlier
/// need not stay ([`ValueGuarantee::Rotating`]). Reading it as [`ValueGuarantee::NotOffered`]
/// is safe as well and merely gives up operations the capability flags say are there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ValueGuarantee {
    /// Requests name only our value. Foreign values cannot be lost. A provider with a zone-wide
    /// commit and rollback (nic.ru) can still publish or discard changes another writer staged
    /// but did not commit; see the provider's `Capabilities` documentation.
    PerValue,
    /// The whole set is written under a condition the provider checks. A concurrent change
    /// makes the write fail instead of being overwritten.
    Conditional,
    /// The whole set is written after a read, unconditionally. A value added by another writer
    /// between the read and the write is lost. The guarantee that a TXT value operation never
    /// overwrites or deletes a foreign value holds only inside one process.
    ReadThenWrite,
    /// The provider keeps a fixed number of most recent values and drops the oldest (acme-dns).
    Rotating,
    /// The provider has no TXT value operations in this crate.
    NotOffered,
}

#[cfg(test)]
mod tests {
    use super::{
        ApexNs, Capabilities, FieldConstraint, FieldKind, Preconditions, ProviderDefaultTtl,
        SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
    };
    use crate::error::Operation;
    use crate::record::{RecordType, RrsetTtl, SoaField};

    const CAPS: Capabilities = Capabilities {
        list_zones: true,
        list_rrsets: true,
        get_rrset: true,
        set_rrset: false,
        delete_rrset: false,
        add_txt_value: true,
        remove_txt_value: false,
        record_types: TypeSet::Listed(&[RecordType::A, RecordType::TXT, RecordType::SOA]),
        read_only_types: &[RecordType::SOA],
        txt_plain_only: true,
        txt_values: ValueGuarantee::PerValue,
        preconditions: Preconditions::ReadThenWrite,
        atomic_rrset_write: false,
        ttl: TtlSupport::PerRrset { min: 60, max: 3600 },
        provider_default_ttl: ProviderDefaultTtl::Absent,
        asynchronous: false,
        list_is_transfer: false,
        cancel_safe: true,
        check_and_list_zones_cancel_safe: true,
        staged_changes: false,
        provider_added_records: &[],
        txt_boundaries: TxtBoundarySupport::NotKept,
        get_soa: true,
        update_soa: true,
        soa_fields: &[SoaField::Minimum, SoaField::Ttl],
        soa_fields_by_plan: &[],
        soa_serial: SoaSerial::Unknown,
        apex_ns: ApexNs::NotWritable,
    };

    #[test]
    fn constraints_count_the_given_keys() {
        let one = FieldConstraint::ExactlyOne(&["a", "b"]);
        let some = FieldConstraint::AtLeastOne(&["a", "b"]);
        let both = FieldConstraint::AllOrNone(&["a", "b"]);
        assert_eq!(one.keys(), ["a", "b"]);
        // (given, exactly one, at least one, all or none)
        let cases: [(&[&str], bool, bool, bool); 6] = [
            (&[], false, false, true),
            (&["a"], true, true, false),
            (&["b"], true, true, false),
            (&["a", "b"], false, true, true),
            // Keys the constraint does not name, and a key given twice, change nothing.
            (&["c"], false, false, true),
            (&["a", "a", "c"], true, true, false),
        ];
        for (given, exactly, at_least, all_or_none) in cases {
            assert_eq!(one.holds(given), exactly, "{given:?}");
            assert_eq!(some.holds(given), at_least, "{given:?}");
            assert_eq!(both.holds(given), all_or_none, "{given:?}");
        }
    }

    #[test]
    fn the_safe_integer_bound_is_exact_in_a_double() {
        let max = FieldKind::MAX_SAFE_INTEGER;
        assert_eq!(max, (1_i64 << 53) - 1);
        // Reason for the casts: the test is about what a double holds.
        #[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
        {
            assert_eq!(max as f64 as i64, max);
            assert_eq!((-max) as f64 as i64, -max);
            // The next integer is not told apart from its neighbor.
            assert_eq!((max + 2) as f64, (max + 1) as f64);
        }
    }

    #[test]
    fn supports_follows_the_flags() {
        assert!(CAPS.supports(Operation::Check));
        assert!(CAPS.supports(Operation::ListZones));
        assert!(!CAPS.supports(Operation::SetRrset));
        assert!(CAPS.supports(Operation::AddTxtValue));
        assert!(!CAPS.supports(Operation::RemoveTxtValue));
        assert!(CAPS.supports(Operation::GetSoa));
        assert!(CAPS.supports(Operation::UpdateSoa));
        assert!(!CAPS.supports(Operation::StagedState));
    }

    #[test]
    fn soa_fields_and_the_other_extras() {
        assert!(CAPS.can_update_soa(SoaField::Minimum));
        assert!(!CAPS.can_update_soa(SoaField::Serial));
        let off = Capabilities {
            update_soa: false,
            ..CAPS
        };
        assert!(!off.can_update_soa(SoaField::Minimum));
        assert!(!CAPS.keeps_txt_boundaries());
        let kept = Capabilities {
            txt_boundaries: TxtBoundarySupport::Kept,
            ..CAPS
        };
        assert!(kept.keeps_txt_boundaries());
        assert!(!ApexNs::NotWritable.is_writable());
        assert!(ApexNs::Writable.is_writable());
        assert!(ApexNs::WritableKeepingProviderServers.is_writable());
    }

    #[test]
    fn type_checks() {
        assert!(CAPS.can_read(RecordType::A));
        assert!(CAPS.can_write(RecordType::A));
        assert!(CAPS.can_read(RecordType::SOA));
        assert!(!CAPS.can_write(RecordType::SOA));
        assert!(!CAPS.can_read(RecordType::MX));
        let any = Capabilities {
            record_types: TypeSet::AnyWithCode,
            ..CAPS
        };
        assert!(any.can_write(RecordType::from_code(65_280)));
        assert!(!any.can_read(RecordType::ALIAS));
        assert!(!any.can_read(RecordType::from_code(255)));
        assert!(!any.can_read(RecordType::from_code(41)));
        assert!(!any.can_read(RecordType::from_code(252)));
    }

    #[test]
    fn ttl_bounds() {
        assert!(CAPS.ttl.accepts(60));
        assert!(CAPS.ttl.accepts(3600));
        assert!(!CAPS.ttl.accepts(59));
        assert!(!TtlSupport::NotSettable.accepts(60));
        let explicit = |secs| RrsetTtl::from_secs(secs).unwrap();
        assert!(CAPS.accepts_ttl(explicit(60)));
        assert!(!CAPS.accepts_ttl(explicit(59)));
        assert!(!CAPS.accepts_ttl(RrsetTtl::ProviderDefault));
        let with_default = Capabilities {
            provider_default_ttl: ProviderDefaultTtl::ForNewRecords,
            ..CAPS
        };
        assert!(with_default.accepts_ttl(RrsetTtl::ProviderDefault));
        assert!(!with_default.accepts_ttl(explicit(3601)));
    }

    #[test]
    fn provider_default_levels() {
        let absent = ProviderDefaultTtl::Absent;
        let new = ProviderDefaultTtl::ForNewRecords;
        let all = ProviderDefaultTtl::Requestable;
        assert!(!absent.exists() && !absent.can_request() && !absent.can_replace_explicit());
        assert!(new.exists() && new.can_request() && !new.can_replace_explicit());
        assert!(all.exists() && all.can_request() && all.can_replace_explicit());
    }
}
