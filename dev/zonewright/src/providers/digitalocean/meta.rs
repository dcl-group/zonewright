//! Metadata of the DigitalOcean provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose fields a source establishes (the client's
//! `records.rs` gives the sources), and the TXT value operations.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::{RecordType, SoaField};

/// The metadata of DigitalOcean.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::DigitalOcean,
    name: "DigitalOcean",
    verified: true,
    // Observed against the live API of DigitalOcean on 2026-12-06 (`live_digitalocean_*`, a zone
    // delegated to `ns1` to `ns3.digitalocean.com`). An rrset at a name that held none of that
    // type was served by all three name servers 0.06 to 0.2 s after the API accepted it. A
    // change or a removal of an rrset the servers had been asked for was not: after an A set
    // written with a TTL of 300 was replaced, one server served the new set after 5.6 s and the
    // other two kept answering the old one, its TTL counting down (300, then 289), until the
    // 120 s wait ended; a set whose TTL had been 300 and then 3600 was served as replaced after
    // 58 s, and after its delete two servers still answered it with a TTL near 3600 and the
    // third with the first set and a TTL of 300 when 120 s had passed. Sets with a TTL of 30
    // that were deleted more than 30 s after the servers were last asked for them were gone at
    // the first question. So each server answers a name and type it was asked for from a
    // cache, for up to the TTL the answer had; the API's own reads show a change at once.
    //
    // What this means for a wait: a value at a new name is visible at once; a value added to,
    // or removed from, an rrset that exists can stay unseen for as long as the TTL the rrset
    // had before, whatever the timeout says. No fixed number covers an rrset someone wrote with
    // a longer TTL (the API takes any up to 2147483647); the default follows the waits of the
    // live tests (below). An application that adds a DNS-01 value
    // to a name that already holds TXT values reads the rrset first and waits at least its TTL
    // (`add_txt_value` gives the new record the TTL of the set).
    //
    // A negative answer is kept too. Observed the same day (the second run of
    // `live_digitalocean_assumptions`): a name that all three servers had answered NXDOMAIN for
    // 0.06 s after the question, and that was created about three seconds later, was served by
    // all three only 9 s into the wait (the third round of questions). In that run a wildcard
    // under the same label, itself never asked for before, was not served by all three at any
    // moment of the 120 s wait: one server served it throughout, one served it at the first
    // question and answered NXDOMAIN at the last, one served it first after 22 s and answered
    // NXDOMAIN at the last. In the run before, where nothing under the label had been asked
    // for before it existed, the same wildcard was served by all three in 0.2 s.
    //
    // The third run of that day ended with an experiment under a label of its own. A name was
    // asked for before it existed (NXDOMAIN from all three after 0.06 s) and then created with
    // a TTL of 30. In the 300 s that followed, the three servers never served it at the same
    // moment: one first served it after 98 s and still did at the last question, one first
    // served it after 68 s and one after 94 s, and both of those answered NXDOMAIN again at the
    // last question. A wildcard created next to it, never asked for before, was served by all
    // three after 0.06 s. So a negative answer for the name that was asked is kept for
    // minutes, and a server's answers flip between the record and NXDOMAIN, which fits several
    // nodes behind one address, each with a cache of its own. The zone's SOA, asked at `ns1`
    // the same day, ends with `1800`: a negative TTL of 1800 s, which the 300 s of the
    // experiment did not reach. The wildcard of the second run is not explained by this: the
    // third run's wildcard, in the same position, was served at once.
    //
    // For DNS-01: never ask the provider's name servers for a name before writing it. A wait
    // that starts after the write (the inspector's) meets none of this at a new name. If
    // something did ask while the name did not exist (an ACME client's own check, a monitor),
    // allow for the negative TTL of the zone's SOA, 1800 s here, and not for the timeout.
    //
    // Observed against the live API of DigitalOcean on 2026-12-07 (the five live tests on a
    // zone delegated to the provider): the longest wait for the name servers was 63.9 s, for the
    // absence of an A rrset deleted after it had been served with a TTL of 60; every other wait
    // ended within 34 s, a write to a new name within 0.2 s. That series raised
    // the default from 120 to 180 s.
    // Observed against the live API of DigitalOcean on 2026-12-10 (live_digitalocean_assumptions).
    // Every authoritative server agreed after 132.4 s in the longest completed wait. The default
    // is twice that wait rounded up to whole minutes (step 13 of `TESTING_PROVIDERS.md`).
    default_propagation_timeout: Some(Duration::from_secs(300)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "api_token",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Personal access token",
        help: "A custom-scoped token with domain read, create, update and delete, and account read.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 30,
            max: 2_147_483_647,
            provider_default: false,
        },
        default: Some("30"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds; at least 30.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.digitalocean.com/v2"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for DigitalOcean.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::MX,
        RecordType::NS,
        RecordType::SOA,
        RecordType::SRV,
        RecordType::TXT,
    ]),
    // "Can only have ttl changed, cannot be deleted" (the API's record type table; design
    // section 3.4: SOA is never writable).
    read_only_types: &[RecordType::SOA],
    // Observed against the live API on 2026-12-06 and 2026-12-07 (`records.rs`, "TXT"): `data`
    // is the value itself, with spaces (also at either end), double quotes, text outside ASCII
    // and more than 255 octets. The client's own check refuses a backslash and an empty value,
    // which the API refuses, and control characters, which it does not serve as stored.
    txt_plain_only: false,
    // Every value is a record of its own, created and deleted by identifier (design section
    // 3.5).
    txt_values: ValueGuarantee::PerValue,
    preconditions: Preconditions::ReadThenWrite,
    // Individual records with IDs: a replacement is several requests (creates, then deletes),
    // and no request carries a condition on the rrset as read.
    atomic_rrset_write: false,
    // The minimum is documented; both bounds were observed against the live API on 2026-12-06
    // (`config.rs`): below 30 is refused, 2147483647 is stored as sent.
    ttl: TtlSupport::PerRecord {
        min: 30,
        max: 2_147_483_647,
    },
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Not offered (design section 2.6): TXT records in the kept reading (the API carries a
    // value as one string, observed 2026-12-06/07).
    txt_boundaries: TxtBoundarySupport::NotKept,
    // The SOA record and the domain's zone file (`soa.rs`). Observed against the live API of
    // DigitalOcean on 2026-12-09 in a throwaway domain that was never delegated: the SOA
    // record's `ttl` is the one writable member ("Can only have ttl changed", the API's record
    // type table), and it set the SOA rrset's TTL, MINIMUM and the zone file's `$TTL` at once,
    // read back and served (at least 300: 30 was refused with `422`); changes of `data` were
    // answered `200` and ignored.
    get_soa: true,
    update_soa: true,
    // MINIMUM and the TTL, only together with one value: the client refuses an update naming
    // one alone before any request, since it would change the other unnamed.
    soa_fields: &[SoaField::Minimum, SoaField::Ttl],
    soa_fields_by_plan: &[],
    // The zone file's serial moved with every change of the domain (an SOA `ttl` change and an
    // A record created below the apex), observed on 2026-12-09; the name servers served the
    // SOA with serial 0 throughout, and `get_soa` reports no serial (`soa.rs`).
    soa_serial: SoaSerial::Provider,
    // Observed on 2026-12-09 in the same domain (`records.rs`, "The zone apex"): an NS record
    // created at the apex was taken, listed and served (by 2 of 3 servers within 15 s); the delete
    // of the provider's own `ns3` record was answered 204, the listing held two and the servers
    // converged on them; the delete of the added record (204) and `ns3` created again (201) were
    // checked by their answer and the listing only. Written per record under `Expect::Matches`,
    // creates before deletes.
    apex_ns: ApexNs::Writable,
};
