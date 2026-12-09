//! Metadata of the nic.ru provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. Field keys, defaults and ranges are those of the earlier TXT-only
//! implementation, with the changes listed in design section 11.3; the client carries the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! TXT value operations, and the record-level operations for the types whose
//! record element the provider's documentation shows and the record model can hold.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

/// The metadata of nic.ru.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::Nicru,
    name: "nic.ru",
    verified: true,
    default_propagation_timeout: Some(Duration::from_secs(1200)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

/// Settings keys (non-secret) and credentials keys (secret).
const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "username",
        secret: false,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Contract number",
        help: "The contract identifier used as the user name, for example 123/NIC-REG.",
        advanced: false,
    },
    ConfigField {
        key: "password",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Password",
        help: "Password of the technical API account.",
        advanced: false,
    },
    ConfigField {
        key: "client_id",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Application ID",
        help: "ID of the OAuth application registered in the account.",
        advanced: false,
    },
    ConfigField {
        key: "client_secret",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Application secret",
        help: "Secret of the OAuth application.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 0,
            max: 2_147_483_647,
            provider_default: true,
        },
        default: Some("30"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds, or provider_default for the zone's default TTL.",
        advanced: true,
    },
    ConfigField {
        key: "scope",
        secret: false,
        required: false,
        kind: FieldKind::Text,
        default: Some(".+:/dns-master/.+"),
        label: "OAuth scope",
        help: "The OAuth scope requested for the token; it can be narrowed to the zones to manage.",
        advanced: true,
    },
    ConfigField {
        key: "min_request_interval_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer { min: 0, max: 60000 },
        default: Some("500"),
        label: "Minimum request interval, ms",
        help: "Minimum time between two requests to the provider, in milliseconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.nic.ru/dns-master"),
        label: "API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
    ConfigField {
        key: "token_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.nic.ru/oauth/token"),
        label: "OAuth token URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// The types of the record-level operations: those whose record element the provider's
/// documentation shows (section 4.6) and that have a canonical text form (design section 4.3),
/// and CAA, whose element was observed (`records.rs`, note 5). HINFO, NAPTR and RP are shown too
/// but have no canonical form; listings carry them as non-canonical data.
const RECORD_TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::CAA,
    RecordType::CNAME,
    RecordType::DNAME,
    RecordType::MX,
    RecordType::NS,
    RecordType::PTR,
    RecordType::SOA,
    RecordType::SRV,
    RecordType::TXT,
];

/// What this version of the crate implements for nic.ru.
///
/// `atomic_rrset_write` is false: a replacement is several requests (staged edits and a
/// commit). The publication is one step all the same: no edit is published before the one
/// commit that publishes all of them, and an operation that fails before its commit has its
/// edits rolled back. `preconditions` is `ReadThenWrite`: neither the edits nor the commit carry
/// a condition on the rrset as read.
///
/// `txt_values` is `PerValue` because no request names a value of another writer. Commit and
/// rollback are zone-wide all the same: changes another writer stages between this client's
/// check of the zone and its commit are published with its own, or discarded by its rollback
/// (design section 11.3).
const CAPABILITIES: Capabilities = Capabilities {
    list_zones: true,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    record_types: TypeSet::Listed(RECORD_TYPES),
    read_only_types: &[RecordType::SOA],
    // Each `string` element is taken literally (observed on 2026-12-07; the client's `records.rs`,
    // note 3): values with spaces, quotes, backslashes and text outside ASCII are written at both
    // levels. Values the client still refuses (empty, longer than 32000 octets, a space at the
    // end, two spaces in a row, octets that are not valid UTF-8, C0 control characters or DEL;
    // observed on 2026-12-07 and 2026-12-08) are refused, by the TXT value operations before any
    // request and by `set_rrset` after its read and before any write.
    txt_plain_only: false,
    txt_values: ValueGuarantee::PerValue,
    preconditions: Preconditions::ReadThenWrite,
    atomic_rrset_write: false,
    // What the API was observed to take on 2026-12-07 (the client's `config.rs`).
    ttl: TtlSupport::PerRecord {
        min: 0,
        max: 2_147_483_647,
    },
    // A record's `ttl` is optional and a record without one takes the zone's default (Docs 4.6):
    // such a record reads as the provider's default, and a write that keeps or requests it
    // sends none. The API has no edit call; a TTL change, to the default as to a number, stages
    // the value again and deletes the old record (see the client's `records.rs`).
    provider_default_ttl: ProviderDefaultTtl::Requestable,
    asynchronous: false,
    list_is_transfer: false,
    // A write dropped after its first edit was sent leaves the zone's mark unconfirmed (the
    // module documentation, `Mark`): if the edits are still staged, every later operation
    // refuses the zone until the staged changes are committed or rolled back by hand (the
    // client's documentation; design sections 3.2 and 11.3).
    cancel_safe: false,
    check_and_list_zones_cancel_safe: true,
    staged_changes: true,
    provider_added_records: &[],
    // Observed against the live API of nic.ru on 2026-12-07, 2026-12-08 and 2026-12-09 (the
    // client's `records.rs`, note 3, "TXT strings kept"; design section 4.4): the `string`
    // elements are listed as sent; the two strings `part one`, `part two` (a record text of 19
    // octets) were served as listed, and every record tried whose text (the elements joined by
    // `" "`) is 258 octets or more was served cut otherwise; the length at which serving starts
    // to differ was not established. With limits (decision 149 (8)): only one string of at most
    // 254 octets of record text and two strings of at most 19 are written and read as kept;
    // refused after the read and before any write are every other form, an empty string (code
    // 4305), and a string with a space at its end or two in a row (rewritten by the API).
    txt_boundaries: TxtBoundarySupport::Kept,
    // The SOA record of the zone listing (documentation 4.5.1, 4.5.2 and 4.6.1; the client's
    // `soa.rs`). Not offered: `update_soa`, since the `<soa>` element is documented as a request
    // form only and no write of it is; the apex NS set (the commit checks NS targets, observed on
    // 2026-12-06). No source says who moves the serial.
    get_soa: true,
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
