//! Metadata of the Selectel v2 provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for every type the API accepts (the client's `records.rs` gives the
//! sources and what was observed at the live API; SOA is read-only, and HTTPS and SVCB are
//! written in the forms listed there), TXT records in the kept reading, `get_soa` (`soa.rs`), and
//! the TXT value operations on values of any bytes.

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldConstraint, FieldKind, Preconditions,
    ProviderDefaultTtl, ProviderMeta, SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet,
    ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of Selectel v2.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::SelectelV2,
    name: "Selectel v2",
    verified: true,
    default_propagation_timeout: None,
    fields: FIELDS,
    // The client's `config.rs` (`validate`): both given and neither given are refused.
    constraints: &[FieldConstraint::ExactlyOne(&["project_id", "project_name"])],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "account_id",
        secret: false,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Account number",
        help: "The Selectel account number, not the login.",
        advanced: false,
    },
    ConfigField {
        key: "project_id",
        secret: false,
        required: false,
        kind: FieldKind::Text,
        default: None,
        label: "Project ID",
        help: "The project that holds the zones; give exactly one of project_id and project_name.",
        advanced: false,
    },
    ConfigField {
        key: "project_name",
        secret: false,
        required: false,
        kind: FieldKind::Text,
        default: None,
        label: "Project name",
        // With a name the client learns the project's ID from the identity service: the token
        // answer states it (`token.project.id`), and the client needs it to tell the project's
        // zones from zones of other projects the API lists (the client's `own_project`).
        help: "The name of the project that holds the zones, whose ID the client takes from the identity service's token answer; give exactly one of project_id and project_name.",
        advanced: false,
    },
    ConfigField {
        key: "username",
        secret: false,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Service user",
        help: "A service user with access to this project only.",
        advanced: false,
    },
    ConfigField {
        key: "password",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Service user password",
        help: "Password of the service user.",
        advanced: false,
    },
    ConfigField {
        key: "user_domain_name",
        secret: false,
        required: false,
        kind: FieldKind::Text,
        default: None,
        label: "User domain",
        help: "The Keystone domain of the service user; the account number by default.",
        advanced: true,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 5,
            max: 604_800,
            provider_default: false,
        },
        default: Some("60"),
        label: "Record TTL, s",
        help: "TTL of a new rrset, in seconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.selectel.ru/domains/v2"),
        label: "DNS API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
    ConfigField {
        key: "auth_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://cloud.api.selcloud.ru/identity/v3"),
        label: "Keystone URL",
        help: "Endpoint of the provider's identity service; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for Selectel v2.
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
        RecordType::ALIAS,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::DNAME,
        RecordType::HTTPS,
        RecordType::MX,
        RecordType::NS,
        RecordType::SOA,
        RecordType::SRV,
        RecordType::SSHFP,
        RecordType::SVCB,
        RecordType::TXT,
    ]),
    // Created with the zone and not editable (design section 3.4; the provider's documentation,
    // see the client's `records.rs`).
    read_only_types: &[RecordType::SOA],
    // Observed against the live API of Selectel on 2026-12-06 (creates of TXT rrsets, the
    // listing, the zone's name servers): quoted content with spaces, `\"`, `\\`, `\DDD` and
    // more than 255 octets is accepted and served as the octets it denotes (the client's
    // `records.rs`), so the TXT value operations take any value (design section 4.4).
    txt_plain_only: false,
    // The rrset is replaced whole by PATCH, which carries no condition (design section 3.5).
    txt_values: ValueGuarantee::ReadThenWrite,
    preconditions: Preconditions::ReadThenWrite,
    // One create or update request carries the whole rrset.
    atomic_rrset_write: true,
    // The range the live API takes: it states 5 as its lower bound and accepted, stored and
    // served 5, 6, 30, 58 and 59 (2026-12-06 to 2026-12-08, the client's `config.rs`), below
    // the documented 60.
    ttl: TtlSupport::PerRrset {
        min: 5,
        max: 604_800,
    },
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // Observed against the live API of Selectel on 2026-12-06, 2026-12-08 and 2026-12-09 (design
    // section 2.6; the client's `records.rs`, "TXT records in the kept reading"): quoted strings
    // are listed as written and served as those strings.
    txt_boundaries: TxtBoundarySupport::Kept,
    // The SOA is listed like any rrset; it "cannot be edited" (design section 3.6; the client's
    // `soa.rs`), so it is read only.
    get_soa: true,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    // The create-zone page: the SOA "includes a zone serial number that changes when the zone
    // is updated".
    soa_serial: SoaSerial::Provider,
    // "NS records for the domain are created automatically ... cannot be edited or deleted"
    // (the add-record page; design section 3.6).
    apex_ns: ApexNs::NotWritable,
};
