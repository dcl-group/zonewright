//! GoDaddy settings, credentials and capabilities, available with or without the feature.

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::RecordType;

// GoDaddy Domains v3 OpenAPI (servers, DNSRecord.ttl):
// <https://developer.godaddy.com/openapi/domains-v3.json>.
pub(super) const DEFAULT_BASE_URL: &str = "https://api.godaddy.com/v3/domains";
pub(super) const TTL_MIN: u32 = 600;
pub(super) const TTL_MAX: u32 = 86_400;

pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::GoDaddy,
    name: "GoDaddy",
    verified: false,
    // In the first live GoDaddy series, the longest completed wait for every authoritative
    // server was 20.39 s, including the assumptions steps before the MX failure. Allow two
    // minutes to leave margin for slower propagation.
    default_propagation_timeout: Some(Duration::from_secs(120)),
    fields: FIELDS,
    constraints: &[],
    capabilities: CAPABILITIES,
};

const FIELDS: &[ConfigField] = &[
    ConfigField {
        key: "api_token",
        secret: true,
        required: true,
        kind: FieldKind::Text,
        default: None,
        label: "Personal access token",
        help: "A GoDaddy PAT with domains.domain:read and, for writes, domains.dns:update.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: TTL_MIN,
            max: TTL_MAX,
            provider_default: false,
        },
        default: Some("600"),
        label: "Record TTL, s",
        help: "TTL of new records, in seconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some(DEFAULT_BASE_URL),
        label: "API URL",
        help: "Endpoint of the Domains v3 API; change it only to point the client at a test server.",
        advanced: true,
    },
];

const CAPABILITIES: Capabilities = Capabilities {
    // The domains listing is not a listing of DNS zones writable by the PAT.
    list_zones: false,
    list_rrsets: true,
    get_rrset: true,
    set_rrset: true,
    delete_rrset: true,
    add_txt_value: true,
    remove_txt_value: true,
    // The observed SOA record exposes its TTL, not RDATA for a complete rrset.
    record_types: TypeSet::Listed(&[
        RecordType::A,
        RecordType::AAAA,
        RecordType::CAA,
        RecordType::CNAME,
        RecordType::MX,
        RecordType::NS,
        RecordType::SRV,
        RecordType::TXT,
    ]),
    // The records API lists NS but excludes it from its write schema.
    read_only_types: &[RecordType::NS],
    txt_plain_only: false,
    txt_values: ValueGuarantee::PerValue,
    preconditions: Preconditions::ReadThenWrite,
    atomic_rrset_write: false,
    ttl: TtlSupport::PerRecord {
        min: TTL_MIN,
        max: TTL_MAX,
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
    update_soa: false,
    soa_fields: &[],
    soa_fields_by_plan: &[],
    soa_serial: SoaSerial::Unknown,
    apex_ns: ApexNs::NotWritable,
};
