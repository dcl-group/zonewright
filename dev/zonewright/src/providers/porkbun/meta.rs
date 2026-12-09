//! Metadata of the Porkbun provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. The client carries the references to the provider's documentation
//! (hard rule 3); `config.rs` gives the sources of the defaults and ranges, `records.rs` those of
//! the record types.
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose content form a source establishes, and the TXT
//! value operations on any value the client sends (`records.rs`, "TXT content").

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Porkbun.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Porkbun,
    name: "Porkbun",
    verified: true,
    // Source: lego providers/dns/porkbun/porkbun.go line 51 (`PropagationTimeout`, default 10
    // minutes), at commit `436c8b7`.
    default_propagation_timeout: Some(Duration::from_secs(600)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "api_key",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "API key",
        help: "The API key (pk1_...), created at porkbun.com/account/api. Each domain must also be opted in to API access.",
        advanced: false,
    },
    ConfigField {
        key: "secret_api_key",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Secret API key",
        help: "The secret API key (sk1_...) shown once when the key was created. A restricted key needs the read and dns permissions.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 60,
            max: 86_400,
            provider_default: false,
        },
        default: Some("600"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds; 60 to 86400. An account whose minimum is higher raises a lower TTL.",
        advanced: true,
    },
    ConfigField {
        key: "min_request_interval_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer { min: 0, max: 60000 },
        default: Some("1000"),
        label: "Minimum request interval, ms",
        help: "Minimum time between two requests to the provider, in milliseconds; 0 turns the spacing off.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.porkbun.com/api/json/v3"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Porkbun.
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // DS since a probe of 2026-12-09 (`records.rs`): taken at a name with an NS record, refused
    // without one, never written at the apex.
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::DS,
        RecordType::HTTPS,
        RecordType::MX,
        RecordType::NS,
        RecordType::SRV,
        RecordType::SSHFP,
        RecordType::SVCB,
        RecordType::TLSA,
        RecordType::TXT,
    ]),
    // The API lists no SOA record ("SOA records and Porkbun default NS records are excluded",
    // `/dns/retrieve`), so SOA is not among the types at all.
    read_only_types: &[],
    // Quoted character-strings with escapes, observed against the live API of Porkbun on
    // 2026-12-07 (`records.rs`, "TXT content"); the values still refused are listed there.
    txt_plain_only: false,
    // Every value is a record of its own, created and deleted by identifier (design section
    // 3.5).
    txt_values: ValueGuarantee::PerValue,
    preconditions: Preconditions::ReadThenWrite,
    // Individual records with identifiers: a replacement is several requests (creates, then
    // deletes), and no request carries a condition on the rrset as read.
    atomic_rrset_write: false,
    // Both bounds were observed on the live API (`config.rs`).
    ttl: TtlSupport::PerRecord {
        min: 60,
        max: 86_400,
    },
    // Every record carries a TTL: one created without `ttl` gets the account's minimum, which
    // a read shows as a number.
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Observed against the live API of Porkbun on 2026-12-07 and 2026-12-09 (the client's
    // `records.rs`, "TXT strings kept"; design section 4.4): quoted strings and bare words are
    // served one string each, an empty string between two others and three strings of 255
    // octets as written. Refused after the read and before any write: a record whose first or
    // last string is empty (the API refuses empty content; an empty string first or last beside
    // others was not tried).
    txt_boundaries: TxtBoundarySupport::Kept,
    // Not offered: "SOA records and Porkbun default NS records are excluded" from the listing
    // (`/dns/retrieve`), and the SOA and the default NS records "cannot be edited"; the NS set
    // the API lists at the apex is not the one the name servers serve (observed on 2026-12-07).
    // Design section 3.6.
    get_soa: false,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
