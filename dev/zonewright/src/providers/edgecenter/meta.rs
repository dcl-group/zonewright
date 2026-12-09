//! Metadata of the EdgeCenter provider: configuration fields, capabilities and defaults.
//!
//! Present in every build. The client and the shared code of `providers::gcore_shared` carry the
//! references to the provider's documentation (hard rule 3).
//!
//! Capabilities describe what this version of the crate implements: `check`, `list_zones`, the
//! record-level operations for the types whose content form a source establishes (the shared
//! `content.rs` gives the sources), the TXT value operations on plain values, and the SOA as the
//! zone's settings (the shared `soa.rs`).

use std::time::Duration;

use crate::id::ProviderId;
use crate::meta::{
    ApexNs, Capabilities, ConfigField, FieldKind, Preconditions, ProviderDefaultTtl, ProviderMeta,
    SoaSerial, TtlSupport, TxtBoundarySupport, TypeSet, ValueGuarantee,
};
use crate::record::{RecordType, SoaField};

/// The metadata of EdgeCenter.
pub(crate) static META: ProviderMeta = ProviderMeta {
    id: ProviderId::EdgeCenter,
    name: "EdgeCenter",
    verified: false,
    // Source: lego providers/dns/internal/gcore/provider.go:19 (`DefaultPropagationTimeout =
    // 360 * time.Second`), which lego's EdgeCenter provider uses
    // (providers/dns/edgecenter/edgecenter.go:38).
    default_propagation_timeout: Some(Duration::from_secs(360)),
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
        label: "Permanent API token",
        help: "A permanent API token of the EdgeCenter account with a role that may change DNS records.",
        advanced: false,
    },
    ConfigField {
        key: "ttl",
        secret: false,
        required: false,
        kind: FieldKind::Ttl {
            min: 1,
            max: 2_147_483_647,
            provider_default: false,
        },
        default: Some("300"),
        label: "Record TTL, s",
        help: "TTL of a new rrset, in seconds; the account's plan sets a minimum.",
        advanced: true,
    },
    ConfigField {
        key: "min_request_interval_ms",
        secret: false,
        required: false,
        kind: FieldKind::Integer { min: 0, max: 60000 },
        default: Some("250"),
        label: "Minimum request interval, ms",
        help: "Minimum time between two requests to the provider, in milliseconds.",
        advanced: true,
    },
    ConfigField {
        key: "base_url",
        secret: false,
        required: false,
        kind: FieldKind::Url,
        default: Some("https://api.edgecenter.ru/dns"),
        label: "DNS API URL",
        help: "Endpoint of the provider's API; change it only to point the client at a test server.",
        advanced: true,
    },
];

/// What this version of the crate implements for EdgeCenter.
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
    // The provider's own (see the shared `records.rs`).
    read_only_types: &[RecordType::SOA],
    // Only plain values (`Txt::is_plain`) in the TXT value operations: an ACME value is one, and
    // no source says how the API treats a quote, a backslash or a non-ASCII byte inside the
    // string. A space inside is carried as is at the record level (the shared `content.rs`
    // gives its source); the value operations do not need one (design section 4.4). Gcore's API
    // was observed to take escapes in the string (2026-12-07), and the Gcore client writes any
    // value; EdgeCenter's API was not observed, and none of that is assumed to hold for it.
    txt_plain_only: true,
    // The rrset is replaced whole by PUT, which carries no condition (design section 3.5).
    txt_values: ValueGuarantee::ReadThenWrite,
    preconditions: Preconditions::ReadThenWrite,
    // One POST or PUT carries the whole rrset with its TTL.
    atomic_rrset_write: true,
    // One TTL per rrset (`InputRRSet.ttl`, `uint32`). The minimum is the plan's (`min_ttl` of
    // `GET /v2/tarifflimits`); no maximum is documented. The client takes RFC 2181's range and
    // leaves the plan's minimum to the API. The plan also bounds the records of one rrset
    // (`max_rrset_size` of the same answer); that bound is left to the API too, so `max_records`
    // is not set.
    ttl: TtlSupport::PerRrset {
        min: 1,
        max: 2_147_483_647,
    },
    // An rrset written without `ttl` gets 300 (`InputRRSet.ttl`, `default: 300`), which a read
    // shows as a number: there is no TTL of the provider's own to read or ask for.
    provider_default_ttl: ProviderDefaultTtl::Absent,
    asynchronous: false,
    list_is_transfer: false,
    cancel_safe: true,
    check_and_list_zones_cancel_safe: true,
    staged_changes: false,
    provider_added_records: &[],
    // TXT records in the kept reading are not offered (design section 4.4): the API carries one
    // string per record (`content`, the EdgeCenter spec), and nothing was observed.
    txt_boundaries: TxtBoundarySupport::NotKept,
    // The SOA as the zone's settings (design section 3.10, from documentation; the shared
    // `soa.rs` gives the sources): `GET` and `PUT /v2/zones/{name}` (the EdgeCenter spec,
    // `OutputZone` and `InputZone`). Not observed against the live API.
    get_soa: true,
    update_soa: true,
    // `primary_server`, `serial`, `refresh`, `retry`, `expiry` and `nx_ttl` (`InputZone`).
    // Not RNAME: `contact` is described as an e-mail address with a name as its example, and
    // its form is not established. Not the TTL: the zone has no member for it.
    soa_fields: &[
        SoaField::Mname,
        SoaField::Serial,
        SoaField::Refresh,
        SoaField::Retry,
        SoaField::Expire,
        SoaField::Minimum,
    ],
    // `can_edit_primary_ns` of `GET /v2/tarifflimits` ("Indicates whether the primary name
    // server can be edited", the EdgeCenter spec, `RemainingLimitsForClientResponse`).
    soa_fields_by_plan: &[SoaField::Mname],
    // Neither the spec nor the knowledge base says whether the provider moves the serial
    // (`serial`: "Zone serial number or a zone update timestamp").
    soa_serial: SoaSerial::Unknown,
    // Not writable: no source says whether the zone's NS rrset at the
    // apex can be replaced.
    apex_ns: ApexNs::NotWritable,
};
